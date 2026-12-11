"""content.book_write — ONE write API over the shared commit engine, two reconciliation MODES.

Both mnem write front-ends stage the SAME thing — a `content.action_log.ActionLog` of adds/deletes with
every nondeterministic field pinned at record time — and land it the SAME way: `content.commit_root` via
`Stack.anchor_actions[_delta]` → `content.commit.build_commit` → `mnembook.update_custodian_metadata`. They
differ ONLY in WHEN they anchor and how they reconcile a concurrent writer:

  · IMMEDIATE (the `content.kilai` shallow-push front-end): stage into a buffered `ActionLog`, then push
    NOW — a bounded rebase loop against the live root, synchronous, with a pull-request fallback on an
    unreconcilable conflict. The kilai worktree.
  · BATCHED (the `content.app_session` window front-end): record each action into the CURRENT window as its
    own create-only object (fast ACK, zero contention), and a background committer replays the whole window
    as ONE anchor. The session-write rail.

This module is the FAÇADE: it DELEGATES to those two existing front-ends
rather than reimplementing the anchor, so callers can move onto one API first with no behavior
change; the shared staging then converges behind the façade. The two modes keep the surface natural
to each front-end — the deep single-staging-path unification is shared below — but both live here, behind one mode
enum, so there is one place that knows "how a book is written."

PURE of chain/GCP the same way its two front-ends are: IMMEDIATE takes a `content.kilai.KilaiLocal`
(itself over an injected stack/chain); BATCHED takes the injected `SessionStore`/`TaskClient` Protocols.
"""
from __future__ import annotations

from enum import Enum
from typing import Any, Callable, Iterable, Optional

from .action_log import ActionLog, action_row

__all__ = ["WriteMode", "ImmediateWriter", "BatchedWriter", "for_mode", "seal_add_action"]


def seal_add_action(archiver: Any, channel_id: Any, path: str, data: bytes, *, key: Any, ytype: str,
                    recorded_at: str, base_kuri: str = "", facts: Optional[dict] = None):
    """THE shared leaf-staging primitive both write modes use: seal one leaf's RAW
    bytes and build its ADD action. The tree leaf IS the sealed blob, so `leaf_kuri == content_kuri == the
    sealed kuri` (the `TreeBook.file` identity). Returns `(kuri, Action)`; the caller then handles the
    action per its reconciliation mode — IMMEDIATE (`content.kilai`) buffers it into the worktree
    `ActionLog`; BATCHED (`BatchedWriter`) records it into the window. `record_add` normalizes `path`, so
    the returned `Action.path` is the normalized form (a caller that dedups by path must use the same
    `normalize_path`). Sealing is nondeterministic (random-nonce), so two calls with identical bytes yield
    DIFFERENT kuris — this primitive is called ONCE per staged leaf.

    `facts`: the record's entry facts (`cascade.record_facts`) when the caller validated it — pinned into
    the action, written into the leaf's folder entry on replay. None for a raw leaf."""
    kuri = archiver.archive(data, channel_id, key=key)
    action = ActionLog().record_add(path, leaf_kuri=kuri, ytype=ytype, size=len(data),
                                    content_kuri=kuri, recorded_at=recorded_at, base_kuri=base_kuri,
                                    facts=facts)
    return kuri, action


class WriteMode(str, Enum):
    """The reconciliation mode a book is written under. `str`-valued so it serializes/compares as its name
    (`WriteMode.IMMEDIATE == "immediate"`), which keeps config/records legible."""

    IMMEDIATE = "immediate"     # synchronous kilai push (rebase loop, PR fallback)
    BATCHED = "batched"         # windowed group-commit (session_write), a background committer anchors


class ImmediateWriter:
    """IMMEDIATE mode — a thin adapter over a `content.kilai.KilaiLocal` (shallow) worktree. `stage_add` /
    `stage_delete` buffer into the worktree's `ActionLog`; `commit` pushes NOW (`push_shallow` → the
    stack's `anchor_actions_delta`), returning the `content.kilai.PushResult` (fast_forward / conflicts /
    halted_exhausted). The kilai worktree seals leaves with ITS OWN content key, so no per-call key is
    taken — this mirrors `KilaiLocal.stage` exactly (delegate, don't reimplement)."""

    mode = WriteMode.IMMEDIATE

    def __init__(self, kilai: Any):
        self._kilai = kilai

    def stage_add(self, path: str, data: bytes, *, recorded_at: str,
                  ytype: Optional[str] = None) -> str:
        """Buffer one add; returns the sealed content kuri (same contract as `KilaiLocal.stage`)."""
        if ytype is None:
            return self._kilai.stage(path, data, recorded_at=recorded_at)
        return self._kilai.stage(path, data, recorded_at=recorded_at, ytype=ytype)

    def stage_delete(self, path: str, *, recorded_at: str) -> None:
        """Buffer one retirement (same contract as `KilaiLocal.stage_delete`)."""
        self._kilai.stage_delete(path, recorded_at=recorded_at)

    def commit(self, *, signer: Any, committed_at: str, max_attempts: int = 5) -> Any:
        """Push the buffered log NOW — the synchronous rebase+anchor, PR fallback on a conflict."""
        return self._kilai.push_shallow(signer=signer, committed_at=committed_at,
                                        max_attempts=max_attempts)


class BatchedWriter:
    """BATCHED mode — a thin adapter over the `content.app_session` window rail. Each `stage_*` seals the
    leaf NOW (chain-free) and records ONE append-only action into the current window as its own create-only
    object, then runs the ACK RULE (`record_and_schedule`: durable action PUT + the window's named commit
    task); a background committer (`bootstrap.session_commit.commit_window`) anchors the whole window. This
    is the exact core of the app-session-write pattern (e.g. the drive service's record writes),
    lifted to `content` so both apps and the façade share it.

    `store_for(book_uuid)` yields the per-book `SessionStore`; `tasks` is the `TaskClient`; `commit_url` is
    the committer endpoint each window task POSTs to. Books + keys are passed PER CALL (an app writes more
    than one book), matching the front-end. There is no separate `commit()` — durability + the anchor
    trigger happen at stage time (that IS the fast-ACK contract); `commit()` is a no-op returning None so a
    caller can treat both modes uniformly."""

    mode = WriteMode.BATCHED

    def __init__(self, *, store_for: Callable[[str], Any], tasks: Any, commit_url: str):
        self.store_for = store_for
        self.tasks = tasks
        self.commit_url = commit_url

    def stage_add(self, book: Any, key: bytes, *, path: str, data: bytes, ytype: str, author: str,
                  recorded_at: str, window: int, action_id: str, base_kuri: str = "",
                  derivative_kuris: Iterable[str] = (), derivative_bytes: int = 0) -> dict:
        """Seal+store the leaf bytes NOW (leaf_kuri == content_kuri == the sealed bytes' kuri, chain-free),
        record the file-leaf action into the window, run the ACK-rule `record_and_schedule`. RAISES if the
        commit task can't be created (the caller must NOT ack). Byte-identical to the app-session
        `_record_bytes` core.

        **`derivative_kuris` CARRIES THE PRESERVATION MODEL INTO THE BATCHED LANE**, and it is the same
        two fields `KilaiLocal.stage_record` sets for the immediate one. A record whose `source.ypath`
        names blobs put with `put_blob` must list them here, or the push files no arikuri for them and
        **the anchor vouches for the record while vouching for none of the bytes it exists to
        preserve** — which is the data-book attestation rule broken by omission, permanently, since a
        yObj seals forever.

        Without it the batched lane could stage only records that hold nothing: any app writing media
        through a session window had either to bypass the window (losing the burst-in-one-anchor
        property) or to file unattested blobs. An app's media uploads are the live case.

        `derivative_bytes` is the plaintext total of those blobs — the SOURCE STATISTICS. It is added
        to the action's `size` so the folder item, every ancestor total and the commit's
        `size_bytes` account for the bytes the entry holds by address; without it a 4 MB picture reads
        as a 2 KB folder entry."""
        action = self.seal(book, key, path=path, data=data, ytype=ytype, recorded_at=recorded_at,
                           base_kuri=base_kuri, derivative_kuris=derivative_kuris,
                           derivative_bytes=derivative_bytes)
        return self.record_action(book, action=action, author=author, window=window, action_id=action_id)

    def seal(self, book: Any, key: bytes, *, path: str, data: bytes, ytype: str, recorded_at: str,
             base_kuri: str = "", derivative_kuris: Iterable[str] = (), derivative_bytes: int = 0,
             facts: Optional[dict] = None):
        """The SEAL half of `stage_add`: bytes into the store, ONE `Action` back — and nothing recorded.

        **SPLIT OUT SO A CALLER CAN SEAL ONCE AND RECORD MORE THAN ONCE.** `seal_add_action` is
        nondeterministic (a fresh nonce per call), so a retry that re-runs `stage_add` seals a SECOND
        leaf kuri for the same bytes. `bootstrap.kilai_window._into_an_open_window` re-records when a
        committer collected the window underneath a write, and its safety argument — "the same pinned
        add lands the same leaf kuri, so the second anchor is a no-op" — was only true if the retry
        re-recorded the SAME action. Re-sealing made it false: when attempt 1 had in fact been
        collected and applied, attempt 2 arrived at the path with a different kuri and, once it
        carried a `base_kuri`, was rejected as a stale update by a rival who did not exist. Sealing
        here and recording with `record_action` per attempt is what makes the docstring's claim true
        by construction."""
        from dataclasses import replace as _replace

        _kuri, action = seal_add_action(book.archiver, book.channel_id, path, data, key=key, ytype=ytype,
                                        recorded_at=recorded_at, base_kuri=base_kuri, facts=facts)
        kept = tuple(k for k in derivative_kuris if k)
        if kept or derivative_bytes:
            action = _replace(action, derivative_kuris=kept,
                              size=int(action.size) + max(0, int(derivative_bytes or 0)))
        return action

    def record_action(self, book: Any, *, action: Any, author: str, window: int, action_id: str) -> dict:
        """The RECORD half of `stage_add`: an already-sealed `Action` into `window` under `action_id`,
        then the ACK-rule `record_and_schedule`. Nothing is sealed here, so recording the same action
        into a second window after a committer took the first lands the same leaf kuri twice — which
        `action_log.replay` converges to one leaf ("identical leaf already there")."""
        from .app_session import record_and_schedule

        rec = {"author": str(author or "operator"), "action": action_row(action)}
        return record_and_schedule(self.store_for(book.book_uuid), self.tasks, book_uuid=book.book_uuid,
                                   window=window, action_id=action_id, record=rec,
                                   commit_url=self.commit_url)

    def record_actions(self, book: Any, *, actions: "list[tuple[Any, str, str]]", window: int) -> list:
        """`record_action` for a burst: `(action, author, action_id)` each, into ONE window — every action
        durable (all but the last together, then the last), then the window's commit task armed ONCE
        (`app_session.record_all_and_schedule`). Returns
        one `record_action` result per action, in order."""
        from .app_session import record_all_and_schedule

        records = [(action_id, {"author": str(author or "operator"), "action": action_row(action)})
                   for action, author, action_id in actions]
        return record_all_and_schedule(self.store_for(book.book_uuid), self.tasks, book_uuid=book.book_uuid,
                                       window=window, records=records, commit_url=self.commit_url)

    def stage_delete(self, book: Any, *, path: str, author: str, recorded_at: str, window: int,
                     action_id: str) -> dict:
        """Record an UNCONDITIONAL retire of the leaf at `path` as a window action (empty
        expected_leaf_kuri ⇒ the committer's replay converges on an already-absent path). Byte-identical to
        the app-session `_record_delete` core."""
        from .app_session import record_and_schedule

        action = ActionLog().record_delete(path, recorded_at=recorded_at)
        rec = {"author": str(author or "operator"), "action": action_row(action)}
        return record_and_schedule(self.store_for(book.book_uuid), self.tasks, book_uuid=book.book_uuid,
                                   window=window, action_id=action_id, record=rec,
                                   commit_url=self.commit_url)

    def commit(self, *, signer: Any = None, committed_at: Optional[str] = None) -> None:
        """No-op: batched writes are already durable + trigger-scheduled at stage time; the window
        committer anchors. Present so a caller can treat IMMEDIATE and BATCHED uniformly."""
        return None


def for_mode(mode: WriteMode, **deps: Any):
    """Construct the writer adapter for `mode`. IMMEDIATE needs `kilai=<KilaiLocal>`; BATCHED needs
    `store_for=`, `tasks=`, `commit_url=`. A thin factory so a caller selects reconciliation by mode and
    the façade wires the matching front-end."""
    mode = WriteMode(mode)
    if mode is WriteMode.IMMEDIATE:
        return ImmediateWriter(deps["kilai"])
    return BatchedWriter(store_for=deps["store_for"], tasks=deps["tasks"],
                         commit_url=deps["commit_url"])
