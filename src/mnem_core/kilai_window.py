"""Window-based session writing for a KILAI WORKTREE — the app pattern
driven by a local timer instead of Cloud Tasks.

`content.book_write` already names the two reconciliation modes an mnem book is written in: IMMEDIATE (a
kilai worktree: buffer into an `ActionLog`, push NOW, rebase against the live root) and BATCHED (the
session rail: record each action into the current 18-second window as its own create-only object, and one
committer anchors the whole window). Until now the BATCHED rail was reachable only from an app that has an
object store and a task queue, so every OTHER caller — the Reading Room, the ops lanes — anchored once per
action. N writes in one second are N anchors racing for one channel lock, each waiting a block; the fast
ones win and a loser can exhaust its retries and be lost.

This module makes the window the common principle by supplying the two things a local lane lacks, and
NOTHING else:

  · the store is `content.app_session.FileSessionStore` (a directory instead of a bucket), so the intent
    is durable before the ack and survives closing the app;
  · the trigger is `content.app_session.TimerTaskClient` (a named daemon timer instead of a named Cloud
    Task), plus `open_windows` at start-up for any window whose process died before its timer fired.

Everything between them is the existing rail, called as-is: `BatchedWriter` seals and records the action,
`record_and_schedule` is the ACK RULE (durable action + armed trigger, then ack — never one without the
other), and the archivist's `bootstrap.session_commit.commit_window` is the committer (INJECTED:
`register_window_committer`, since it stays in the archivist), with the same `.committing` claim,
the same deterministic collect, the same CAS arbitration and the same `.committed` sentinel. The anchor is
`Stack.anchor_window`, which is the same rebase-against-the-live-root the immediate push uses: a stale
local write is replayed onto whatever the tree is NOW, per path, and a path a concurrent writer moved
first comes back in `rejected` rather than silently overwriting them.

What a caller gets: the request path never touches the chain (it seals bytes and writes one small file),
so filing is fast; a burst of writes inside one window lands as ONE anchor; and reads stay honest through
`content.app_session.overlay`, which shows an author their own un-anchored write.
"""
from __future__ import annotations

import json
import logging
import time
import uuid
from typing import Any, Callable, Optional

#: The fields a `record_many` item may carry — the whole vocabulary, closed. **AN UNREAD FIELD IS
#: REFUSED, NOT IGNORED**, because the cost of ignoring one is permanent: the natural typo
#: `derivative_kuri` (singular) would anchor the record green with its blobs never attested — the
#: data-book attestation rule broken by omission, and a yObj seals forever. `.get()` with a default
#: is the right way to read an OPTIONAL field; it is the wrong way to decide whether a field exists.
BURST_ITEM_KEYS = frozenset({"path", "data", "ytype", "author", "base_kuri",
                             "derivative_kuris", "derivative_bytes"})

#: The committer `KilaiWindow.commit` delegates to: `commit_window(local_stack, book_uuid, channel_id, window, *,
#: store, signer, committed_at, pipeline=, prepared=, message=) -> dict`. It is the archivist's
#: `bootstrap.session_commit.commit_window`, which stays there (it anchors through `Stack`), so it is INJECTED
#: (B11 wave c): the archivist registers it when `bootstrap.kilai_window` is imported.
_COMMITTER: dict = {}


def register_window_committer(commit_window: Callable[..., dict]) -> None:
    """Name the committer every `KilaiWindow.commit` delegates to. Registering again replaces it."""
    if not callable(commit_window):
        raise TypeError(f"commit_window must be callable, got {commit_window!r}")
    _COMMITTER["commit_window"] = commit_window


def window_committer() -> Callable[..., dict]:
    """The registered committer. Refuses when there is none: a window that cannot be anchored must not be
    reported closed, and core has no committer of its own to fall back to."""
    try:
        return _COMMITTER["commit_window"]
    except KeyError:
        raise ValueError("no window committer is registered: KilaiWindow.commit anchors through the archivist's "
                         "bootstrap.session_commit.commit_window, registered when bootstrap.kilai_window is "
                         "imported; another product calls "
                         "mnem_core.kilai_window.register_window_committer(commit_window) first") from None


def _kuri_list(value: Any, *, where: str) -> list:
    """`derivative_kuris` as a list of non-empty strings — and a bare string is a refusal, not a
    sequence. `"blake3://…"` iterates per character, and eleven one-character "kuris" pass every
    non-empty check and get filed as arikuris, permanently."""
    if isinstance(value, (str, bytes)):
        raise ValueError(f"{where}: `derivative_kuris` is a single string; it must be a list of kuris "
                         f"(a string iterates per character, and each character would be attested)")
    return [str(k) for k in (value or ()) if k]


class StaleBaseInWindow(ValueError):
    """An update whose base the OPEN WINDOW has already moved past.

    Its own error, not a bare `ValueError`, because a caller must be able to tell it from the other
    refusals this lane raises: it is the one that means *somebody else got there first, inside the
    same 18 seconds* — retryable after a re-read, where a failed validation or a bad path is not.
    `action_log.MergeConflict` is its twin one layer down, raised when the collision is discovered at
    replay against the anchored tree instead."""


class KilaiWindow:
    """The window lane over one shallow kilai worktree.

    `record_add` / `record_delete` are the request path: seal, record, arm, return — the ack carries the
    window the write joined and when that window closes, which is the only latency the author is promised.
    `commit_due` is the sweep the timer fires into and that a caller runs at start-up. `signer` is the key
    the anchor is signed with; it is taken per construction because a lane writes one book as one hand.
    """

    def __init__(self, kilai: Any, *, store: Any, signer: Any, author: str = "operator",
                 now: Callable[[], float] = time.time,
                 committed_at: Optional[Callable[[], str]] = None,
                 tasks: Any = None, commit_url: str = "local://commit-window",
                 on_rejected: Optional[Callable[[int, list], None]] = None):
        from .app_session import TimerTaskClient
        from .book_write import BatchedWriter

        self.kilai = kilai
        self.store = store
        self.signer = signer
        self.author = author
        self._now = now
        self._committed_at = committed_at or (lambda: _iso(now()))
        # **THE LOSER OF A COMPARE-AND-SWAP IS TOLD THROUGH THIS, ON EVERY ROUTE.** `commit_window`
        # returns `rejected`, and `flush()` / `commit_due()` hand that back — but the lane's own
        # documented trigger is the TIMER, and `_fire` returned nothing, so on the default route the
        # only trace of a dropped write was a `logging.info` one layer down that nothing in the estate
        # read. "Comes back in `rejected` if somebody moved it first" was true only for a caller that
        # did not exist. The hook is called with `(window, rejected)` from `commit` itself, so the
        # timer, a flush and a sweep all reach it; the default names the paths at WARNING.
        self.on_rejected = on_rejected or self._warn_rejected
        # the timer fires straight into this lane's own committer — there is no endpoint in process, so
        # the payload the rail writes (`{book, w}`) is read back here rather than POSTed anywhere
        self.tasks = tasks if tasks is not None else TimerTaskClient(self._fire, clock=now)
        # The FLOOR a new action may join. Normally 0 — the window is pure arithmetic on the clock. It
        # rises only when `flush()` closes a window ahead of its time, so a write arriving in the same
        # wall-clock window as a flush opens the NEXT one instead of joining a window already marked
        # `.committed`, which would leave it durable and never anchored.
        self.min_window = 0
        # **THE URL IS ONLY A PLACEHOLDER WHILE THE TRIGGER IS A TIMER.** `TimerTaskClient` fires
        # `self._fire` in this process and carries `url` solely to satisfy the `TaskClient` protocol
        # — there is no endpoint in process — so the default says what it is. A DURABLE trigger is a
        # queue that POSTs, and then the URL is the address of the committer that will collect this
        # window minutes from now, in some other instance: it must be absolute, and it must name the
        # SERVICE rather than a revision, because the revision that armed the task may be gone by
        # the time it fires. Passed per construction, like the signer, because it belongs to the
        # deployment rather than to this module.
        self._writer = BatchedWriter(store_for=lambda _b: store, tasks=self.tasks,
                                     commit_url=commit_url)

    # ---- the request path -------------------------------------------------------------------------

    def record_add(self, path: str, data: bytes, *, ytype: Optional[str] = None,
                   author: Optional[str] = None, base_kuri: str = "",
                   load: Optional[Callable[[str], dict]] = None) -> dict:
        """Seal one leaf's bytes into the book's store and record the add into the current window.
        Returns `{window, closes_at, key}` — ack only on a return, never on a raise (the ACK RULE).

        **`base_kuri` MAKES THIS A COMPARE-AND-SWAP** (`action_log.replay`): the add applies only
        if the path STILL holds that leaf when the window is replayed onto the live tree, and comes
        back in `rejected` if somebody moved it first. Left empty — the default, and right for a
        record being created — the add is unconditioned and the last writer wins. An app that reads a
        record, shows it in a form and files the result should pass the kuri it read
        (`KilaiLocal.leaf_kuri_at`), or two people editing one record silently overwrite each other.

        THE GATE RUNS HERE, not at replay: a `.yobj` is validated against its ytype (book-local types
        first) by the worktree's own `_validated_record` — the SAME gate `KilaiLocal.stage` applies — so
        the window cannot ack a record the committer would later refuse. §10 rule 1: replay must never be
        the first place an action can fail, and unlike an app (which validates in its request handler
        before it reaches the rail) this lane IS the request handler. `load` offers a caller's own type
        docs to that resolution, exactly as `stage` does, for a lane that holds a type doc the book's
        `/.ytypes/` has not been fetched for (`ops/file-request-kilai.py` validating a request leaf
        against `physical.requests.REQUEST_LOCAL_TYPE` is the live case)."""
        from .kilai import DEFAULT_LEAF_YTYPE

        data, ytype, facts = self.kilai._validated_record_facts(  # noqa: SLF001 — one gate, not two
            path, data, ytype or DEFAULT_LEAF_YTYPE, load)
        # **SEALED ONCE, RECORDED PER ATTEMPT, GUARDED PER ATTEMPT.** Three things the retry needs,
        # and the first version of this got two of them wrong:
        #
        # · Sealing is nondeterministic, so re-running `stage_add` on retry sealed a NEW leaf kuri for
        #   the same bytes — and when attempt 1 had in fact been collected and applied, attempt 2
        #   arrived with a different kuri and a base the path had moved past: rejected as stale, and
        #   the hook blamed a rival who did not exist. Sealing once (`seal`) and re-recording the
        #   SAME action (`record_action`) is what makes "the second anchor is a no-op" true: replay
        #   converges an identical leaf before it ever looks at the base.
        # · The base was settled ONCE per call, on the theory that re-checking would see attempt 1's
        #   own add and refuse it. But a retry crosses into the NEXT window (`commit` raises the floor
        #   first), a window the guard had never inspected — so two conditioned writers who each read
        #   the anchored leaf could both land there, coalesce to one, and report `applied: 2`. The
        #   guard runs on EVERY attempt, against the window the action actually enters. It used to
        #   also carry an `own` set so a retry could tell its earlier attempt from a rival; the
        #   floor-raise in `_into_an_open_window` made that unreachable, and `_base_against_window`
        #   explains where the property went.
        from .app_session import claim_token
        from dataclasses import replace as _replace

        key = self.kilai.key
        # THE LEAF IS WRITTEN ON THE BOOK WRITE GRANT, durable at origin when the `with` exits and before
        # anything is recorded — see `KilaiLocal.staged_writes`.
        with self.kilai.staged_writes() as book:
            action = self._writer.seal(book, key, path=path, data=data, ytype=ytype,
                                       recorded_at=self._committed_at(), base_kuri=base_kuri, facts=facts)
        # The claim's token comes from the CALLER'S intent — author, cleartext, base — never from the
        # sealed leaf, which a retry re-seals into a different value. See `app_session.claim_token`.
        token = claim_token(author or self.author, data, base_kuri, ytype=ytype)

        def stage(w: int) -> dict:
            base = self._base_against_window(w, path, base_kuri, claim_with=token)
            return self._writer.record_action(book, action=_replace(action, base_kuri=base),
                                              author=author or self.author, window=w,
                                              action_id=uuid.uuid4().hex)

        return self._into_an_open_window(stage)

    def _base_against_window(self, window: int, path: str, base_kuri: str, *,
                             claim_with: str = "", pending_log: Any = None) -> str:
        """The base this write must carry so its compare-and-swap means what the caller intended —
        or a refusal, when the window already holds a write this one would silently discard.

        Called on every attempt, against the window the action actually enters.

        **THIS USED TO CARRY AN `own` SET — the leaf kuris this call had already recorded — so that a
        retry finding its OWN earlier attempt pending did not read it as a rival. It is gone, because
        it became unreachable and unreachable safety code that says it is load-bearing is worse than
        no safety code at all.** `_into_an_open_window` now raises `min_window` the moment it finds a
        window closed, so every retry enters a strictly HIGHER window — one that cannot hold this
        call's earlier attempt. Measured: mutating the `own` branch to raise killed nothing in 594
        tests, while on the version before the floor-raise it killed the test written for it.

        What replaced it is `replay`'s own convergence: `action_log.replay` skips an action whose
        leaf already IS the effective leaf at that path BEFORE it evaluates staleness, so the same
        sealed action arriving in two windows anchors once and rejects nothing. If the floor-raise
        ever regresses, a retry meeting its own pending write is REFUSED rather than silently
        coalesced — loud, and in the safe direction.

        **AN UNCONDITIONED WRITE OVER A PENDING CONDITIONED ONE IS ALSO A REFUSAL.** The guard was
        one-directional: it fired only when the INCOMING write carried a base, so a create with none,
        or a `record_delete`, coalesced straight over somebody's compare-and-swap — she was promised a
        hearing if she lost, and lost without one. The tree that results is a legal serialization,
        which is why that ranked below the two-writers case; the promise is the same either way.

        **THE WINDOW COALESCES BY PATH, AND THE CAS IS EVALUATED AFTER THAT.** `_final_intent` keeps
        ONE action per path — the last — and `replay` then compares that survivor's `base_kuri`
        against the live tree. So a base computed from an action the coalescing is about to discard
        is compared against a tree that action never reached. Two shapes, both silent:

        · **create, then edit, in one window.** The edit's base is the create's leaf (an author
          reading their own write through `overlay`, which this lane offers for exactly that). The
          create is coalesced away, the path holds NOTHING on the live tree, the edit is rejected as
          stale — and the record does not exist. Both writes were acked. Measured: `applied: 1`,
          `rejected: [the path]`, `read_shallow` → `NotInTree`.

        · **two writers, one window.** Both read the anchored leaf, both pass it. Only the second
          survives coalescing, its base still matches, and it applies. The first is neither applied
          nor rejected, and the committer reports `applied: 2`.

        Neither is reachable without `base_kuri`, so both arrived with it — which is why this is
        decided here rather than left to the caller.

        **CHAIN, OR REFUSE — and the choice is made by what the base points AT.** A base equal to
        the pending action's own leaf is an author editing their own un-anchored write: the chain is
        legitimate and its base against the live tree is the FIRST write's base, so it is inherited.
        Anything else is a base the window has already moved past, and the write is stale before it
        is recorded — so it is refused HERE, not dropped at replay. §10 rule 1: replay must never be
        the first place an action can fail, and an ack is a promise (`_into_an_open_window`'s ACK
        RULE). Telling the loser at record time is the whole difference between a conflict and a
        disappearance.

        `pending_log` is the window's `collect_actions` when the caller already read it for this attempt —
        `record_many` reads it ONCE for the whole burst (every base is resolved before any leaf is
        recorded, so one listing answers for all of them), where a read per leaf was a LIST + a GET per
        pending action, per leaf, on the shared store."""
        from .action_log import ADD
        from .app_session import collect_actions
        from .cascade import normalize_path

        here = normalize_path(path)
        pending = None
        log = pending_log if pending_log is not None else collect_actions(self.store, window)
        for a in log.actions:
            if a.path == here:
                pending = a                       # the LAST one, which is the one that survives
        if pending is None or pending.kind != ADD:
            # **NOTHING PENDING IS THE RACY ANSWER, AND THIS IS WHERE IT STOPS BEING ADVISORY.**
            # Two concurrent conditioned writers both reach this line, both having seen an empty
            # window, and without a claim both go on to record — the window coalesces to one and the
            # committer reports `applied: 2` with nothing rejected. `_claim` is one create-only
            # put, so exactly one of them proceeds. Taken HERE rather than in the caller because the
            # read and the decision must not be separable: anywhere else is another gap of the same
            # shape as the one being closed.
            #
            # A pending action at this path takes the branches below instead, and needs no claim: the
            # guard decides those from what is already in the store, which is not a race — an author
            # chaining off their OWN un-anchored write is sequential by construction, and the write
            # it chains from is already holding the claim.
            if base_kuri and claim_with:
                self._claim(window, here, claim_with)
            return base_kuri                      # nothing pending, or a delete a later write supersedes
        if not base_kuri:
            if pending.base_kuri:
                raise StaleBaseInWindow(
                    f"this window already holds a compare-and-swap at {here!r} (base "
                    f"{pending.base_kuri}); an unconditioned write here would coalesce over it and "
                    f"its author would be told nothing. Re-read the record (`overlay`) and file "
                    f"against what is there, or wait for the window to anchor.")
            return base_kuri                      # an unconditioned write over an unconditioned one
        if pending.leaf_kuri == base_kuri:
            # **AN UNCONDITIONED PENDING WRITE CANNOT BE CHAINED OFF, AND INHERITING ITS EMPTY BASE
            # IS NOT A SMALLER ANSWER — IT IS THE WRONG ONE.** An empty base means "apply
            # unconditionally" (`action_log.replay` reads it that way), so inheriting it turns the
            # author's compare-and-swap into last-writer-wins: a write anchored at this path by
            # somebody else between the create and the commit would be overwritten, with `rejected`
            # empty and the committer reporting success. Measured — that is a clobber this lane
            # would be introducing, in the same breath as fixing a loss.
            #
            # The chain's true precondition is "the path was ABSENT when I created it", and `Action`
            # has no way to say that: empty means unconditioned, and there is no expect-absent. So
            # the honest answer is to refuse the chain rather than express it wrongly. `flush()` is
            # the way through — anchor the create, then edit against a base that is real.
            if not pending.base_kuri:
                raise StaleBaseInWindow(
                    f"the update at {here!r} is based on a record this window created but has not "
                    f"anchored, and that create was unconditioned. Its precondition is \"the path "
                    f"was absent\" — which an action cannot express, so inheriting its empty base "
                    f"would silently downgrade your compare-and-swap to last-writer-wins and could "
                    f"overwrite a write anchored meanwhile. `flush()` the create, then edit against "
                    f"the anchored leaf.")
            return pending.base_kuri              # the chain hangs off the first write's base
        raise StaleBaseInWindow(
            f"the update at {here!r} names base {base_kuri or '(none)'}, but this window already "
            f"holds a write leaving {pending.leaf_kuri!r} there. The window coalesces by path, so "
            f"recording this would discard one of the two writes without telling either author — "
            f"refusing instead. Re-read the record (`overlay`, which shows your own un-anchored "
            f"write) and file the edit against what is actually there.")

    def _claim(self, window: int, path: str, token: str) -> None:
        """Take the create-only claim on `(window, path)` — the ATOMIC half of the guard above.

        **`_base_against_window` READS THE WINDOW AND THEN RECORDS, AND NOTHING SITS BETWEEN.** Two
        genuinely concurrent conditioned writers therefore both pass the read, both record, the
        window coalesces to one, and the committer reports `applied: 2` with nothing rejected — one
        acked write gone, and its author told nothing. Reaching it needs real
        interleaving inside the store's list-then-write, which one operator at one keyboard never
        produces and eleven residents on a shared store do.

        The claim is one create-only `put_new`, and every `SessionStore` gives the same two answers:
        identical bytes are an idempotent no-op, different bytes raise `PreoccupiedName`. So the
        TOKEN decides who it is — and **it is the caller's intent, never the sealed leaf.** The first
        version passed `leaf_kuri`, and because sealing is nondeterministic that made this
        docstring's own claim ("a retry re-puts the same bytes and walks through") false for every
        caller-level retry: the retry re-sealed, computed a different token, and was refused — told
        that another writer held the path, about itself, with a remedy that could not help because
        the record had not moved. `app_session.claim_token` carries what is hashed and why.

        **A CLAIM IS NOT RELEASED, AND THAT IS DELIBERATE.** Its scope is one window, so a claimant
        that dies after claiming and before recording costs the next writer at that path a refusal
        until the window closes — bounded by the cadence, and the cheaper of two errors: the other
        way round loses a write. `flush()` closing the window early shortens it further. That cost
        is tolerable only because a DEAD claimant pays it: a LIVE one that failed between claiming
        and recording recomputes the same token and is let through, which is the whole reason the
        token cannot be per-attempt.

        **ONLY A CONDITIONED WRITE CLAIMS, AND THAT LEAVES HALF THE GUARD ADVISORY.**
        Two unconditioned adds to one path coalescing, last-writer-wins, is the documented model and
        stays. But the guard below is deliberately two-directional: an UNCONDITIONED write over a
        pending CONDITIONED one is also a refusal ("she was promised a hearing if she lost, and lost
        without one"). That half is still decided from a racy read, so interleaved it loses a write
        silently — measured at `applied: 2, rejected: []` both before and after this claim. Closing
        it needs the unconditioned writer to learn that a conditioned write is pending, which a
        create-only key at one path cannot say on its own. So: the lost write is
        closed, and the sentence "the window guard becomes a decision" is true of one direction."""
        from .app_session import claim_key
        from .cloud_store import PreoccupiedName, UnverifiableName

        try:
            self.store.put_new(claim_key(window, path), token.encode("utf-8"))
        except UnverifiableName as exc:
            # **NOT A RIVAL, AND SAYING SO MATTERS.** `put_new` is strict on a session key, so a
            # collision it cannot verify — a 503 on one metadata HEAD, no local crc32c — refuses
            # rather than falling through to "benign re-push" (which would switch the whole guard
            # off silently). Refusing is right; reporting it as another writer is the same wrong
            # diagnosis this claim was fixed to stop giving, and it points the author at the wrong
            # remedy: a rival means re-read and re-file, this means file the same edit again.
            raise StaleBaseInWindow(
                f"the window's claim on {path!r} could not be confirmed, so your update was refused "
                f"before it was recorded rather than dropped when the window anchored — nothing of "
                f"yours was lost. This is the STORE failing to answer, not another writer: {exc}. "
                f"File the same edit again.") from exc
        except PreoccupiedName as exc:
            # `from exc`, not `from None`: the store's own sentence says WHICH object and which
            # comparison decided it, and a refusal that throws that away is a refusal an operator
            # cannot check.
            raise StaleBaseInWindow(
                f"another writer holds {path!r} in this window and got there first. Your update was "
                f"refused before it was recorded rather than dropped when the window anchored, so "
                f"nothing of yours was lost — re-read the record and file the edit against what is "
                f"there now.") from exc

    def record_media(self, path: str, data: bytes, *, derivative_kuris: "list[str]",
                     derivative_bytes: int = 0, ytype: Optional[str] = None,
                     author: Optional[str] = None, base_kuri: str = "",
                     load: Optional[Callable[[str], dict]] = None) -> dict:
        """One SOURCE-BEARING record into the current window — the batched twin of
        `KilaiLocal.stage_record`.

        **THE PRESERVATION MODEL IS ONE RECORD AND SEVERAL BLOBS, AND THE BLOBS NEED THE ANCHOR TO SAY
        SO.** Bytes go in by content address with `KilaiLocal.put_blob` — no tree path, no action,
        durable before anything anchors. The record staged here is the folder's ONLY leaf; its
        `source.ypath` / `thumbnail.ypath` name those blobs, and listing them as `derivative_kuris` is
        what makes the push file their arikuris alongside the record's. A blob nobody listed is a blob
        the anchor does not vouch for — the data-book attestation rule broken by omission, and
        permanently, because a yObj seals forever.

        `record_add` could not do this: it has no way to name what a record holds, so the batched lane
        could stage only records that hold nothing. An app writing media through a session window had
        to bypass the window — losing the very property the window exists for, a burst landing as ONE
        anchor — or file bytes nothing attests. An app's media uploads are the live case and the reason this
        exists.

        `derivative_bytes` is the plaintext total of those blobs, added to the leaf's size so a
        picture's folder entry, its ancestors' totals and the commit's `size_bytes` account for the
        bytes it holds by address rather than for its metadata alone.

        The gate is the same as `record_add`'s and runs HERE rather than at replay, for the same
        reason: this lane IS the request handler, so replay must never be the first place an action
        can fail.

        `base_kuri` is `record_add`'s compare-and-swap, here too — a media record is edited (a caption,
        a re-derived thumbnail) exactly as any other, and a one-item `record_many` could already say
        which version it was editing while this could not: same semantics, two surfaces, one of them
        last-writer-wins. Resolved once per call through `_base_against_window`, as `record_add` does."""
        from .kilai import DEFAULT_LEAF_YTYPE

        if not str(path).endswith(".yobj"):
            raise ValueError(f"a source-bearing record is staged at a `.yobj` path, got {path!r}")
        # **A SOURCE-BEARING RECORD NAMES AT LEAST ONE BLOB.** Accepting an empty list in silence
        # stages a record whose `source.ypath` points at bytes the anchor will never attest — the
        # omission this method exists to make impossible, arriving through its own front door. A
        # record that holds nothing is `record_add`'s; a caller reaching for THIS one with nothing to
        # list has lost the kuris somewhere upstream, and the time to say so is before it seals.
        derivs = _kuri_list(derivative_kuris, where=f"record_media at {path!r}")
        if not derivs:
            raise ValueError(
                f"record_media at {path!r} names no blob in `derivative_kuris`. A source-bearing "
                f"record's anchor must vouch for the bytes it holds by address, permanently — with "
                f"nothing listed the record would seal pointing at bytes nothing attests. A record "
                f"that holds nothing is staged with `record_add`.")
        data, ytype, facts = self.kilai._validated_record_facts(  # noqa: SLF001 — one gate, not two
            path, data, ytype or DEFAULT_LEAF_YTYPE, load)
        from .app_session import claim_token
        from dataclasses import replace as _replace

        key = self.kilai.key
        with self.kilai.staged_writes() as book:   # the book write grant, durable on exit
            action = self._writer.seal(book, key, path=path, data=data, ytype=ytype,
                                       recorded_at=self._committed_at(), base_kuri=base_kuri,
                                       derivative_kuris=derivs, derivative_bytes=int(derivative_bytes or 0),
                                       facts=facts)
        token = claim_token(author or self.author, data, base_kuri, ytype=ytype,
                            derivative_kuris=derivs,
                            derivative_bytes=int(derivative_bytes or 0))

        def stage(w: int) -> dict:
            base = self._base_against_window(w, path, base_kuri, claim_with=token)
            return self._writer.record_action(book, action=_replace(action, base_kuri=base),
                                              author=author or self.author, window=w,
                                              action_id=uuid.uuid4().hex)

        return self._into_an_open_window(stage)

    def record_many(self, items: "list[dict]", *, author: Optional[str] = None,
                    load: Optional[Callable[[str], dict]] = None, root: Any = "live",
                    on_phase: Optional[Callable[[str], None]] = None) -> dict:
        """Several leaves into **ONE window**, atomically with respect to the committer.

        **THE DEFECT THIS CLOSES IS A RECORD THAT IS BRIEFLY FINDABLE AND BRIEFLY NOT.** A caller
        filing a record and the leaves that FIND it — an index entry, facet leaves — had to call
        `record_add` once per leaf, and a committer firing between two of those calls collects the
        window holding the first. The rest land in the next window, so the record anchors without the
        leaves that make it discoverable: present, searchable by nothing, and no error anywhere.
        `_into_an_open_window` already protects ONE action against that; nothing protected a BURST.

        It surfaced as a load-correlated test failure in a client app (two anchors where one was
        required) — 10/10 green on a quiet machine, failing at 3.4s and 12.4s run times.
        That correlation is the tell: the gap between two `record_add` calls is where the committer
        has to fire, and a slow process widens it. CI machines are loaded, so the loaded case is the
        live one.

        **EVERY LEAF IS VALIDATED BEFORE ANY IS STAGED.** The gate runs here rather than at replay
        (see `record_add`), and for a burst that ordering is load-bearing in a second way: a refusal
        on the fourth leaf must not leave three already sealed into a window. Validate all, then stage
        all.

        **THE RETRY IS SAFE FOR A BURST FOR THE REASON IT IS SAFE FOR ONE ACTION** — see
        `_into_an_open_window`: re-recording replays the same pinned adds, which land the same leaf
        kuris at the same paths, and the second anchor is a no-op on the tree. At least once, never at
        most once. What must not happen is a burst SPLIT across two windows, and that is exactly what
        this removes.

        **A BURST MAY CARRY A SOURCE-BEARING RECORD**, via the same `derivative_kuris` /
        `derivative_bytes` an item can name for `record_media`. Without it an app filing an upload had
        to choose between the two guarantees this class exists to give: `record_media`, for ONE record
        that names the blobs it holds, or `record_many`, for a burst that cannot be split — never
        both. An app's media uploads are the live case: a media record and the timeline entry announcing it
        must land in one anchor, and the entry is an ordinary leaf while the record holds bytes
        by address.

        `items` are `{path, data, ytype?, author?, base_kuri?, derivative_kuris?, derivative_bytes?}`.
        Returns the usual ack plus `keys` — one per leaf, in order — because a caller that filed five
        leaves needs five keys, and `key` alone would quietly answer for one of them.

        **A BURST PAYS ITS ROUND TRIPS ONCE, NOT PER LEAF.** Counted on a client app's store (three
        leaves) over the gateway wiring: three chain root reads (a type resolver per leaf), three window
        listings (a base check per leaf), three PUTs one after another and three `create_named` for the
        one task name — fifteen serial round trips around the one bulk write. Now the burst builds ONE
        resolver (one root read, or none: `root` pins it — pass the root the operation already read, `None`
        for an unborn book; the default `"live"` reads origin's once), lists the window ONCE per attempt, writes
        all but its LAST action concurrently and the last only once they are durable, and arms the task once
        (`BatchedWriter.record_actions`). The ORDER is unchanged: validate all, then seal all and write them
        durable at origin, then record — an action is recorded only after every leaf it names is durable
        (push-before-record) — and a burst that fails while recording leaves its last item unrecorded, as the
        serial loop did, so a caller that puts its announcing leaf last never announces a half-burst.

        **`root` MUST BE ORIGIN'S ROOT.** The gate reads the book's anchored types from it. A SHALLOW worktree's
        `KilaiLocal.root_kuri` is origin's live root; a FULL worktree's is its LOCAL tree's, which may hold
        types origin does not (or lack ones it does). Pass `kilai._origin_root()` — or nothing — from a full
        one. (A client app's lanes are usually shallow.)

        `on_phase(name)` is told as each step ends — `"validate"`, `"flush"` (sealed and written at origin
        in one bulk request), `"record"` (bases, claims, actions, task, the window check) — so a caller's
        clock can attribute the burst. It must not raise; it is not guarded."""
        from .kilai import DEFAULT_LEAF_YTYPE, LIVE_ROOT

        phase = on_phase or (lambda _name: None)

        if not items:
            raise ValueError("record_many needs at least one leaf — an empty burst is a caller bug, "
                             "and acking one would report a window nothing was placed in")

        # **ONE PATH TWICE IN ONE BURST IS REFUSED.** `_final_intent` coalesces by path and keeps the
        # last, so a burst naming a path twice silently discards one of its own leaves — the caller
        # gets an ack, `keys` for both, and one of them never existed. That is the same silence the
        # base chaining below removes, arriving from inside a single call instead of across two, and
        # a caller cannot mean it: a burst is atomic, so "both" is the only reading of two adds.
        from .cascade import normalize_path as _norm

        seen: dict = {}
        for i, item in enumerate(items):
            # **THE ITEM VOCABULARY IS CLOSED, AND A FIELD THIS LANE DOES NOT READ IS A REFUSAL.**
            # Every optional field below is read with `.get()`, which is right for "absent means the
            # default" and silently wrong for "present under a name nothing reads": `derivative_kuri`
            # anchors the record green with its blobs unattested, forever. Naming the unread field
            # costs the caller one retry; not naming it costs the archive an attestation it can never
            # get back. Checked before the duplicate-path scan, so the first thing a caller hears is
            # the first thing wrong with the item.
            unread = set(item) - BURST_ITEM_KEYS
            if unread:
                raise ValueError(
                    f"record_many item {i} carries field(s) {sorted(unread)} this lane does not read "
                    f"(the vocabulary is {sorted(BURST_ITEM_KEYS)}). An unread field is refused rather "
                    f"than ignored: a misspelt `derivative_kuris` would anchor the record with its "
                    f"blobs never attested, and a yObj seals forever.")
            # the shape check belongs with the vocabulary check — before the yObj gate, so a caller
            # hears about a malformed field before they hear about the record it decorates
            _kuri_list(item.get("derivative_kuris"), where=f"record_many item {i}")
            here = _norm(item["path"])
            if here in seen:
                raise ValueError(
                    f"record_many names {here!r} twice (items {seen[here]} and {i}). The window "
                    f"coalesces by path and keeps the last, so one of these two leaves would be "
                    f"dropped without a word. File the state you want once.")
            seen[here] = i

        prepared = []
        # ONE resolver for the burst: its memo and its one root read are shared by every leaf
        # `root="live"` (the default) reads origin's root once for the burst; a pin — `None` for an unborn
        # book, else the root the caller read — reads none
        resolver = self.kilai._local_type_resolver(  # noqa: SLF001 — the gate's own resolver
            load, root=LIVE_ROOT if root == "live" else root)
        for i, item in enumerate(items):
            data, ytype, facts = self.kilai._validated_record_facts(  # noqa: SLF001 — one gate
                item["path"], item["data"], item.get("ytype") or DEFAULT_LEAF_YTYPE, load,
                resolver=resolver)
            prepared.append((item["path"], data, ytype, item.get("author") or author or self.author,
                             str(item.get("base_kuri") or ""),
                             _kuri_list(item.get("derivative_kuris"), where=f"record_many item {i}"),
                             int(item.get("derivative_bytes") or 0), facts))
        phase("validate")

        from .app_session import claim_token
        from dataclasses import replace as _replace

        key = self.kilai.key
        # **EACH LEAF IS STAMPED SEPARATELY, as `record_add` stamps its own.** A first cut hoisted
        # `self._committed_at()` out of the loop — one timestamp for the burst, which reads like a
        # tidier way to say "these happened together". It is not: the stamp is what the projection
        # orders by, and giving several leaves in one window an identical one lost an index entry
        # in a client app's calendar query. The burst shares a WINDOW, which is the thing that matters; it
        # does not share an instant, and nothing asked it to. And the stamps are pinned HERE, at the
        # one seal — so a retry re-records the same leaves with the same stamps (see `record_add`).
        # **THE WHOLE BURST IS ONE BULK WRITE** on the book write grant — a record, its timeline entry
        # and its facet go to origin in ONE request, not one `/authorize-write` + PUT each (SL6b,
        # `KilaiLocal.staged_writes`). All durable when the `with` exits, before any leaf is recorded.
        with self.kilai.staged_writes() as book:
            sealed = [(path, who, base,
                       self._writer.seal(book, key, path=path, data=data, ytype=ytype,
                                         recorded_at=self._committed_at(), base_kuri=base,
                                         derivative_kuris=derivs, derivative_bytes=held, facts=facts),
                       claim_token(who or self.author, data, base, ytype=ytype,
                                   derivative_kuris=derivs, derivative_bytes=held))
                      for path, data, ytype, who, base, derivs, held, facts in prepared]
        phase("flush")

        def stage_all(w: int) -> dict:
            # **EVERY BASE IS RESOLVED BEFORE ANY LEAF IS RECORDED**, for the reason the validation
            # above is hoisted: `_base_against_window` can REFUSE, and a refusal on the fourth leaf
            # must not leave three already recorded into the window. Per attempt, against the window
            # the burst actually enters — see `record_add`.
            # EVERY base resolved — and every claim taken — before ANY leaf is recorded, for the
            # reason the validation is hoisted: a refusal on the fourth leaf must not leave three
            # already in the window.
            # The window is LISTED ONCE for the burst: no leaf is recorded until every base is settled,
            # so the one read describes the window every check below is made against.
            from .app_session import collect_actions
            window_log = collect_actions(self.store, w)
            bases = [self._base_against_window(w, path, base, claim_with=token, pending_log=window_log)
                     for path, _who, base, _act, token in sealed]
            results = self._writer.record_actions(
                book, window=w, actions=[(_replace(a, base_kuri=b), who, uuid.uuid4().hex)
                                         for (_p, who, _base, a, _t), b in zip(sealed, bases)])
            return {**results[-1], "keys": [r.get("key") for r in results]}

        ack = self._into_an_open_window(stage_all)
        phase("record")
        return ack

    def record_delete(self, path: str, *, author: Optional[str] = None) -> dict:
        """Record a retirement of `path` into the current window. Same ack contract.

        A delete is unconditioned, and it is held to the same rule as an unconditioned add: over a
        pending compare-and-swap at this path it is refused (`_base_against_window`), because
        coalescing would discard that write and its author would be told nothing."""
        def stage(w: int) -> dict:
            self._base_against_window(w, path, "")   # refuses over a pending conditioned write
            return self._writer.stage_delete(
                self.kilai.session_book(), path=path, author=author or self.author,
                recorded_at=self._committed_at(), window=w, action_id=uuid.uuid4().hex)

        return self._into_an_open_window(stage)

    def _into_an_open_window(self, record: Callable[[int], dict], *, attempts: int = 4) -> dict:
        """Record an action into a window that is still OPEN when the record lands — re-recording into
        the next one if a committer collected the window underneath it.

        THE RACE THIS CLOSES. Reading the window id and writing the action are two steps, and the work
        between them is not small: `stage_add` seals the leaf and writes it THROUGH to origin's store,
        which in a gateway deployment is an HTTP PUT. A committer that starts in that gap — a flush, the
        start-up sweep, the window's own timer — lists the window's actions, anchors them and marks the
        window `.committed`. The action then lands in a window nothing will ever collect again, and the
        caller is told it is durable and scheduled. It is durable; nothing is scheduled. `open_windows`
        skips a marked window forever, so it is silently lost — the exact failure this lane exists to
        remove, moved from the chain to the store.

        `min_window` alone does not close it: the floor stops a filing that reads the window AFTER the
        flush, and this one read it before. So the check has to come after the write, and it has to see a
        committer that has STARTED as well as one that has finished — which is why `.committing` counts.
        `commit` raises the floor before it collects, so an ordinary timer commit is caught here too.

        Re-recording can duplicate an action whose window was collected between our write and our check:
        that is deliberate. Replaying the same pinned add twice lands the same leaf kuri at the same
        path — the second anchor is a no-op on the tree — whereas losing it is not recoverable. At least
        once, never at most once.

        **THAT SENTENCE IS TRUE ONLY IF `record` RE-RECORDS THE SAME SEALED ACTION.** For its first
        two releases it did not: every attempt re-ran `stage_add`, which seals afresh (a new nonce, a
        new leaf kuri), so a retry after a collected attempt landed a second leaf — and once an action
        could carry a `base_kuri`, that second leaf was a stale update rejected against the first.
        Callers now seal once and pass `record_action` per attempt (`BatchedWriter.seal` /
        `record_action`), and re-check the window guard on every attempt with their own leaf kuris
        recognised as self — because the retry crosses into the NEXT window, which the first check
        never saw."""
        from .app_session import committed_key, committing_key

        last = None
        for _ in range(attempts):
            w = self._window()
            res = record(w)
            if not self._window_closed(w, committing_key(w), committed_key(w)):
                return self._ack(w, res)
            # **RAISE THE FLOOR, OR EVERY ATTEMPT TARGETS THE SAME CLOSED WINDOW.** `_window()` is
            # `max(window_id(now), min_window)`, and `min_window` is per-PROCESS memory. When the
            # committer that closed this window ran HERE, `commit` raised the floor and the retry
            # moved on. When it ran in ANOTHER INSTANCE — which is the whole point of a shared session
            # store — this process's floor is untouched, the clock has not moved, and all four
            # attempts re-record into the window somebody else already marked `.committed`. The
            # caller is then told `could not place the action in an open window after 4 attempts`:
            # a hard refusal of a perfectly good write, for a resident who merely pressed Store and
            # was routed to a different instance within the same 18 seconds.
            #
            # Worse than the refusal is what the attempts leave behind: four actions sitting in a
            # committed window, which `overlay` still shows their author as pending (it scans the
            # window span without skipping a committed one). A post the app REFUSED is listed back
            # as staged, never anchors, and disappears when the scan slides past it — "briefly
            # findable and briefly not", arriving from the other direction.
            #
            # So a closed window raises the floor exactly as `flush()` does, and the next attempt
            # opens the next window. Measured on two `Lanes` over one object store.
            self.min_window = max(self.min_window, w + 1)
            last = (w, res)
        raise RuntimeError(                     # never ack a write that may be in a collected window
            f"could not place the action in an open window after {attempts} attempts "
            f"(last tried {last[0] if last else '?'}) — the caller must NOT ack")

    def _window_closed(self, w: int, committing: str, committed: str) -> bool:
        """Whether a committer has started or finished `w` — the check AFTER the record lands.

        The two markers are independent objects, so on a shared store they are asked CONCURRENTLY: one
        round trip of latency where the serial `or` paid two for every open window (the common answer —
        both absent — is exactly the case that could not short-circuit). SL7b."""
        if self.min_window > w:
            return True
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            answers = list(pool.map(self.store.exists, (committing, committed)))
        return any(answers)

    def _window(self) -> int:
        from .app_session import window_id
        return max(window_id(self._now()), self.min_window)

    def _ack(self, window: int, res: dict) -> dict:
        from .app_session import window_close_at
        ack = {"window": window, "closes_at": window_close_at(window), "key": res.get("key"),
               "trigger_armed": bool(res.get("task_created"))}
        # `keys` rides along for `record_many`, and is ABSENT for a single add rather than a
        # one-element list — a caller that filed one leaf should not have to unwrap a list, and a
        # caller that filed five must not be answered for one of them by `key`.
        if res.get("keys") is not None:
            ack["keys"] = res["keys"]
        return ack

    # ---- the committer ----------------------------------------------------------------------------

    def due(self) -> list:
        """Closed windows holding actions that nothing has anchored — the start-up sweep's work list.
        `min_window` rides along: a window this lane flushed is closed from that moment, so one whose
        anchor failed is owed NOW rather than when the clock happens to agree."""
        from .app_session import open_windows
        return open_windows(self.store, now=self._now(), floor=self.min_window)

    def commit(self, window: int, *, pipeline: Any = None, prepared: Any = None,
               message: Any = None) -> dict:
        """Anchor one window. Delegates to the SAME committer the app lane's endpoint calls.

        Raises the floor FIRST: from here on nothing new joins this window, which is half of what makes
        `_into_an_open_window`'s check sound (the other half is the committer's own `.committing` mark,
        written before it collects). `prepared` is a `session_commit.prepare_window` result a caller
        took beside the lane's build — its `.committing` mark already precedes its collection, so the
        check stays sound however late the floor is raised. `message`, if given, is the committer's own
        account of this window — it rides through `commit_window` onto the commit yObj's summary."""
        commit_window = window_committer()
        self.min_window = max(self.min_window, int(window) + 1)
        out = commit_window(self.kilai.local_stack, self.kilai.origin.book_uuid,
                            self.kilai.origin.channel_id, int(window), store=self.store,
                            signer=self.signer, committed_at=self._committed_at(),
                            **({"pipeline": pipeline} if pipeline is not None else {}),
                            **({"prepared": prepared} if prepared is not None else {}),
                            **({"message": message} if message is not None else {}))
        # **SURFACED HERE, BECAUSE THIS IS THE ONE PLACE EVERY ROUTE PASSES THROUGH.** The timer's
        # `_fire`, a `flush()` and a `commit_due()` sweep all land in `commit`, so a caller who set
        # `on_rejected` hears about a dropped write however the window closed. The anchor has ALREADY
        # landed and is marked by the time this runs, so a hook that raises must not be allowed to
        # turn a landed commit into a reported failure — `commit_due` would record `done: False` for
        # a window that is done, and the next sweep would find it `already`. The hook's error is its
        # own; it is logged and the commit's result is returned as the commit's result.
        if out.get("rejected"):
            try:
                self.on_rejected(int(window), list(out["rejected"]))
            except Exception:  # noqa: BLE001 — a reporting hook must never re-write a commit's outcome
                logging.getLogger("kilai_window").exception(
                    "on_rejected hook raised for window %s; the anchor landed regardless", window)
        return out

    def _warn_rejected(self, window: int, rejected: list) -> None:
        """The default `on_rejected`: name the paths at WARNING. INFO is where the committer already
        put it, and INFO is where nothing was looking — a write an author was acked for and that will
        never land is a warning by any reading of the word."""
        logging.getLogger("kilai_window").warning(
            "window %s on %s: %d acked update(s) dropped as stale (somebody else's write won): %s",
            window, self.kilai.origin.book_uuid, len(rejected),
            [r.get("path") for r in rejected])

    def flush(self) -> list:
        """Anchor everything owed INCLUDING the open window — "don't wait for the cadence".

        The window exists to spare a burst N anchors, not to make an author wait when nothing more is
        coming: a single ask at 11pm should not sit for 18 seconds because the cadence says so. So a
        caller with a reason (the operator pressed it, the app is shutting down, a test wants
        determinism) can close the current window now.

        The floor is what makes that safe. Committing an open window marks it `.committed`, and a write
        arriving a second later would otherwise join that same window id — durable, acked, and anchored
        by nobody. After a flush, new actions open the next window instead."""
        self.min_window = self._window() + 1   # set BEFORE the open window commits: nothing else joins
        return self.commit_due()               # …and `due` now counts it closed, so this covers it too

    def commit_due(self) -> list:
        """Anchor every due window, oldest first. A window that RAISES is left un-marked and stays due —
        the next sweep is its retry, exactly as the task queue's backoff is in the app lane — and the
        remaining windows are still attempted, so one poisoned window does not hold up the rest."""
        out = []
        for w in self.due():
            try:
                out.append(self.commit(w))
            except Exception as e:               # noqa: BLE001 — reported per window, never fatal here
                row = {"done": False, "window": w, "error": str(e)}
                if getattr(e, "busy", False):    # `session_commit.WindowBusy`: another committer has it
                    row["busy"] = True
                out.append(row)
        return out                               # a raise is the retry SIGNAL, not the caller's problem

    def _fire(self, payload: bytes) -> None:
        w = json.loads(bytes(payload).decode("utf-8"))["w"]
        self.commit(int(w))

    # ---- reads ------------------------------------------------------------------------------------

    def overlay(self, anchored: dict, *, windows: int = 4) -> dict:
        """`anchored` (path → kuri) with this lane's UN-ANCHORED windows applied on top, so an author
        reads their own write the moment it is acked.

        `windows` spans the open window AND the ones just behind it: a window closes before its committer
        has landed anything, so an overlay of only the open window blinks a just-written record out of the
        listing for as long as the anchor takes (amended after it was seen live). The default of 4
        is the open window plus the last three closed IN WALL-CLOCK TERMS — which is why the two ends of
        the scan are pinned to different things below."""
        from .app_session import collect_actions, committed_key, overlay, window_id

        # THE TOP END IS `_window()`, NOT `window_id(now)` — THE AUTHOR COULD NOT READ THEIR OWN WRITE
        # AFTER A FLUSH. `flush` raises `min_window`, so the next write lands in a window AHEAD of
        # wall-clock (that is exactly what `_window` returns), while this scan only ever looked
        # BACKWARD from the wall-clock window. Measured on the Reading Room's prefs lane: a write after
        # a flush landed in the window after the last one this scanned, so the record was
        # durable, acked, and invisible to its own writer — the one thing this method exists to prevent.
        #
        # THE BOTTOM END STAYS ON WALL-CLOCK, and that is not symmetry for its own sake. Anchoring both
        # ends to the floor slides the whole span forward, dropping one real window per raise — and a
        # window whose anchor FAILED is precisely the one that stays un-committed, stays owed, and still
        # holds actions the author should see. Four failed flushes inside one 18s window (chain down,
        # operator pressing "anchor now") walked an owed write straight out of the scan. Pinning `lo` to
        # wall-clock keeps the documented four-window guarantee AND adds the ahead windows.
        current = self._window()
        lo = min(window_id(self._now()), current) - int(windows) + 1
        pending: list = []
        for w in range(lo, current + 1):
            if w != current and self.store.exists(committed_key(w)):
                continue                         # anchored: it is IN `anchored` already
            pending.extend(collect_actions(self.store, w).actions)
        pending.sort(key=lambda a: (a.recorded_at or "", a.path))
        return overlay(anchored, pending)

    def close(self) -> None:
        """Drop armed timers. Their windows keep their actions and no `.committed` mark, so `due()` at the
        next start hands them back — shutting down loses nothing that was acked."""
        cancel = getattr(self.tasks, "cancel_all", None)
        if callable(cancel):
            cancel()


def _iso(epoch: float) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(float(epoch), datetime.timezone.utc).isoformat()
