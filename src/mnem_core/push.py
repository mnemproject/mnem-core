"""W1 — the receiver side of push replication.

A node accepts a pushed commit-delta from an authenticated **actant**, content-validates every blob,
stages it, and reports the completeness gap. Pre-staging is safe because content is content-addressed:
a blob whose bytes don't hash to its kuri is rejected (tampering), and a fragment for a root that is never
anchored is unreachable → swept by `sweep_orphans`.

Decoupling: authorization is injected (bind `reqauth.authorize_write` to the chain) so this module stays
chain-agnostic; `_folder_child_kuris` is reused so the completeness walk matches replication exactly.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping

from .merge import read_commit
from .replicate import (_as_yobj, _folder_child_kuris,
                        _vcs_tree_kuri, tree_closure)
from .store import blake3_kuri


class PushRejected(Exception):
    """The push is not accepted: unauthorized, or a content-address mismatch (tampering)."""


@dataclass
class PushAck:
    new_root: str
    stored: list[str]        # kuris newly written this push
    already: list[str]       # kuris already present (idempotent re-push)
    missing: list[str]       # referenced under new_root but still absent → the tree is not yet complete

    @property
    def complete(self) -> bool:
        """True iff `new_root` is now fully resolvable here (nothing dangling) — the receiver can serve it."""
        return not self.missing


def _missing_under(store, root_kuri: str) -> set[str]:
    """Kuris referenced under `root_kuri` but ABSENT from `store` — the completeness gap, computed without
    raising (so a delta push whose base isn't here reports what it still needs, rather than erroring)."""
    missing: set[str] = set()
    seen: set[str] = set()
    stack = [root_kuri]
    while stack:
        k = stack.pop()
        if k in seen:
            continue
        seen.add(k)
        if not store.has(k):
            missing.add(k)
            continue                          # absent → a gap; can't descend further
        data = store.get(k)
        kids = _folder_child_kuris(data)      # None for a leaf blob (terminal)
        if kids:
            stack.extend(c for c in kids if c)
        else:                                 # §10: a vcs_commit leaf's vtree crosses the Merkle
            vtree = _vcs_tree_kuri(_as_yobj(data))   # boundary as a string — follow it, else the
            if vtree:                                # vtree gap is never checked (silent false-complete)
                stack.append(vtree)
    return missing


def receive_push(store, new_root_kuri: str, fragment: Mapping[str, bytes], *,
                 authorize: Callable[[], None]) -> PushAck:
    """Accept a pushed fragment `{kuri: bytes}` meant to (with what's already stored) complete the tree
    under `new_root_kuri`. `authorize()` raises if the pusher isn't an authorized actant. Verify EVERY
    blob's content address first (a single mismatch rejects the whole push — nothing is staged), then stage
    idempotently, then report the completeness gap (`missing`)."""
    authorize()
    for kuri, data in fragment.items():
        if blake3_kuri(data) != kuri:
            raise PushRejected(f"content-address mismatch for {kuri}")   # tampering → reject wholesale
    stored, already = [], []
    for kuri, data in fragment.items():
        (already if store.has(kuri) else stored).append(kuri)
        store.put(data)                       # content-addressed → idempotent, lands under `kuri`
    return PushAck(new_root=new_root_kuri, stored=sorted(stored), already=sorted(already),
                  missing=sorted(_missing_under(store, new_root_kuri)))


# ----------------------------------------------------------------------------------------------------
# W2 — the uploader side: split the delta (structure vs bulk), push attempt-until-N (advisory).
# ----------------------------------------------------------------------------------------------------

def split_delta(fragment: Mapping[str, bytes], commit_kuri: str) -> tuple[dict, dict]:
    """Split a commit-delta `{kuri: bytes}` into (**structure**, **bulk**). Structure = the folder yObjs +
    the commit yObj — root-dependent, pushed UNDER the commit lock. Bulk = the leaf blobs — immutable +
    root-independent, replicated OUTSIDE the lock (or skipped for deep-archive). A blob is structure iff it
    is the commit or parses as a folder list yObj."""
    structure, bulk = {}, {}
    for kuri, data in fragment.items():
        is_structure = kuri == commit_kuri or _folder_child_kuris(data) is not None
        (structure if is_structure else bulk)[kuri] = data
    return structure, bulk


@dataclass
class PushResult:
    new_root: str
    acked: list[str]                 # hosts that accepted a COMPLETE push
    target: int
    errors: list[tuple]              # (host, reason) for unreachable / incomplete

    @property
    def satisfied(self) -> bool:
        """Did we reach the advisory target? Informational only — the caller never blocks the commit on it."""
        return len(self.acked) >= self.target


def push_to_receivers(new_root: str, fragment: Mapping[str, bytes], hosts, *,
                      send: Callable, target: int = 1) -> PushResult:
    """**Attempt-until-N**: push `fragment` to candidate `hosts` in order until `target` receivers ACK a
    COMPLETE push, then stop. **Advisory** — never raises on shortfall (a degraded cluster still commits;
    the follow/pin layer catches up). `target=0` contacts nobody (solo / deep-archive bulk-skip).
    `send(host, new_root, fragment) -> PushAck` delivers to one receiver (raises on unreachable)."""
    acked: list[str] = []
    errors: list[tuple] = []
    for host in hosts:
        if len(acked) >= target:
            break
        try:
            ack = send(host, new_root, fragment)
        except Exception as e:                 # unreachable / down / full → next candidate
            errors.append((host, str(e)))
            continue
        if getattr(ack, "complete", False):
            acked.append(host)
        else:
            errors.append((host, f"incomplete: {len(getattr(ack, 'missing', []))} missing"))
    return PushResult(new_root=new_root, acked=acked, target=target, errors=errors)


class PullRequestProtectionError(Exception):
    """The protection set for the open pull requests could not be fully computed.

    RAISED, NOT LOGGED, and that is the whole point. `open_pull_request_closure` feeds `sweep_orphans`'
    `protect`, and a sweep is a DELETE. A partial protection set is indistinguishable from a complete
    one at the call site, so swallowing the failure means sweeping with less protection than the caller
    believes it has — which deletes exactly the proposals whose bytes were already in trouble. The first
    version did `except Exception: pass`, and because `tree_closure` accumulates into its own local set,
    one missing kuri under a fork root discarded the ENTIRE partial walk: protection collapsed from 33
    kuris to 3 and the next sweep took the tip's tree, silently. Fail CLOSED: no protection set, no
    sweep."""


#: The request statuses at which a pull request no longer needs its bytes pinned. `done` — the content is
#: reachable from main. `rejected`/`closed` — nobody is going to merge it. `failed` is DELIBERATELY NOT
#: here even though it is terminal-ish in `REQUEST_STATUSES`: it means "approved + attempted, did not
#: fully land", which is a merge somebody is likely to retry, and un-pinning a retryable proposal is how
#: the retry finds nothing.
SETTLED_PR_STATUSES = ("done", "rejected", "closed")


def open_pull_request_closure(store, pull_requests, *, book_uuid=None) -> set:
    """The kuris every OPEN pull request depends on. Pass this to `sweep_orphans`' `protect`.

    WHY THIS FUNCTION HAS TO EXIST. `sweep_orphans` decides what to
    keep by walking the CODE BOOK's anchored roots. A pull request's record lives in the REQUEST book,
    and the thing it points at is by construction NOT reachable from any anchored root — a proposal is
    exactly "content pushed without flipping main". So an open PR's tip is invisible to that walk, while
    `candidates` is documented as "recently staged kuris", which is precisely what a proposal is.

    Wire the GC with the obvious candidate set and no protection and it deletes the tips of every PR
    awaiting review: the records survive, attesting kuris that resolve to nothing, and a merger cannot
    tell that from corruption. Silently, for every open proposal at once.

    WHAT GETS PROTECTED, and each entry earns its place:
      * `to_commit_kuri`'s FULL CLOSURE — not the kuri alone. The design says "closure" and the first
        version added it bare, which is not the same thing at all: the tip then READS while its vtree is
        swept, so the merger's diff dies on a store miss with the commit sitting there intact. That case
        is reachable today, because `to_root_kuri` is OPTIONAL in the record and `ingest_filer` passes
        `params` through verbatim — a PR with only a tip is filable right now.
      * `to_root_kuri`'s closure when present, which additionally covers a deferred `vcs_merge_state`
        leaf (a path inside the fork's tree) and any ancestry not reachable from the tip.
      * `base_commit_kuri`, bare — it is a pointer for the reviewer's diff, and if it is not reachable
        from the target's own history there is nothing to walk.

    `book_uuid` (the PR's `target`, which the record always carries) enables the BYTES: without it
    `tree_closure` walks structure only, so a `document`/`media` leaf's sealed `source.ypath` blob is
    unprotected and a lane-B bundle survives as yObjs pointing at nothing. `replicate.tree_closure`
    warns about exactly this, which is why `manifest`/`sync_tree` pass it.

    Records are read defensively — `params` is free-form, and a PR filed by an older writer must be
    protected as far as it can be rather than skipped, because skipping deletes the OLDEST proposals'
    tips first and those are the ones nobody has reviewed yet.

    TWO THINGS THIS CANNOT DO, stated so a caller does not assume them:
      * it is a GC veto driven by client-supplied kuris, so a stream of open PRs pins unbounded bytes
        and costs an unbounded walk. A public intake needs a cap and a TTL upstream of here;
      * it is a SNAPSHOT. A PR filed between this call and the sweep is unprotected. Read the queue
        AFTER staging and as late as possible before sweeping, or leave a grace window on `candidates`.

    Raises `PullRequestProtectionError` if any part of the walk fails — see that class."""
    keep: set = set()
    blobs: set = set()
    for pr in pull_requests or ():
        if (pr.get("status") or "pending") in SETTLED_PR_STATUSES:
            continue
        params = pr.get("params") or {}
        target = book_uuid or pr.get("target")
        base = params.get("base_commit_kuri")
        if isinstance(base, str) and base:
            # The THIRD kuri field, and the one left unguarded while the commit message claimed "typed
            # guards on both walks". `base_commit_kuri=['a']` raised `TypeError: unhashable type` out of
            # `keep.add`.
            keep.add(base)
        tip = params.get("to_commit_kuri")
        if tip:
            # THE ANCESTOR COMMITS, which `tree_closure` does NOT reach: it follows `tree_kuri` and never
            # `parents[]`. So the tip's closure pins the SNAPSHOT and not the DAG SEGMENT — and a merge
            # needs the segment, because `rescue_branch`/`rescue_stranded` graft by walking
            # `read_commit(k)["parents"]`. Without this the blessed state is: the tip reads, the diff
            # renders, the operator approves, and the MERGE dies on a store miss. The same half-fix shape
            # as adding the tip bare, one level further in. This is `rescue_branch`'s own walk.
            todo, seen = [tip], set()
            while todo:
                k = todo.pop()
                if not isinstance(k, str) or not k or k in seen:
                    # A NON-STRING is not a kuri. `params` is free-form, so `to_commit_kuri: 123` and a
                    # `parents: "abc"` fanned out by `todo.extend` both arrive here — and `store.has`
                    # raises on them, escaping as a bare ContentError rather than the
                    # PullRequestProtectionError this function's docstring tells callers to catch.
                    continue
                seen.add(k)
                keep.add(k)
                try:
                    present = store.has(k)
                except Exception:  # noqa: BLE001 — a malformed key is not a torn store
                    continue
                if not present:
                    # ABSENT ends this line of the walk. The bytes are already gone, so there is nothing
                    # to protect and refusing the queue would buy nothing while handing any seated
                    # member a kill switch. Everything OLDER than an absent commit is unreachable from
                    # here and therefore also unprotected — unavoidable, since the parent links live in
                    # the commit we cannot read.
                    continue
                try:
                    # INSIDE the try, and the distinction is the whole point: `store.has` is
                    # `backend.exists`, while `store.get` VERIFIES THE HASH. So a present-but-ROTTED
                    # commit fails here, not above — and with this read outside the guard it escaped as a
                    # raw `ContentError` rather than the `PullRequestProtectionError` the docstring tells
                    # callers to catch. That is the one case where refusing is unambiguously right, and
                    # it was the one case not getting the documented type.
                    obj = _as_yobj(store.get(k))
                except Exception as e:  # noqa: BLE001 — present but unreadable: torn
                    where = "tip" if k == tip else "ancestor commit"
                    raise PullRequestProtectionError(
                        f"{where} {k} of PR #{params.get('pr_number')} in book {target} is present but "
                        f"will not read ({e}) — its bytes are rotted, so the protection set is "
                        f"incomplete and refusing beats sweeping around a hole.") from e
                if not isinstance(obj, dict) or "tree_kuri" not in obj:
                    # PRESENT AND READABLE AND NOT A COMMIT — the third case the absent/torn binary
                    # omitted, and the round-2 kill switch surviving in it. `read_commit` is a raw
                    # `json.loads`, so a `to_commit_kuri` naming any sealed leaf blob (or a folder, or
                    # the string "main" — the sibling field is literally `source_branch`) raised
                    # "the closure is TORN" about a perfectly healthy store, halting the collector for
                    # the WHOLE queue on one wire-written record. There is nothing under a leaf to lose:
                    # keep the bare kuri and stop.
                    continue
                try:
                    # THE SNAPSHOT, not just the commit. `tree_closure` runs on the tip and the fork root
                    # but NOT on the ancestors this loop collects — so their commit yObjs were protected
                    # and their vtrees were swept, which breaks the invariant `replicate.py` states
                    # verbatim: "a present commit always implies its snapshot present". The consequences
                    # were the bad kind: the merge-base rediff the request-loop skill prescribes raises
                    # `ContentError`, `rescue_branch` SUCCEEDS anyway, and the resulting book is torn —
                    # the merge reports success and the code book stops replicating.
                    keep |= tree_closure(store, k, home_book_uuid=target, _blobs=blobs)
                except Exception as e:  # noqa: BLE001 — a REAL commit whose closure will not walk: torn
                    raise PullRequestProtectionError(
                        f"could not FINISH walking ancestor commit {k} of PR "
                        f"#{params.get('pr_number')} in book {target}: {e}. The commit is present, is a "
                        f"commit, and its closure is TORN — so the protection set is incomplete, and "
                        f"refusing beats sweeping around a hole. (An ABSENT commit, and a kuri that is "
                        f"not a commit at all, are both tolerated.)") from e
                parents = obj.get("parents")
                if isinstance(parents, (list, tuple)):
                    todo.extend(parents)
        for root in (tip, params.get("to_root_kuri")):
            if not root:
                continue
            if not isinstance(root, str) or not root:
                continue
            keep.add(root)
            try:
                present = store.has(root)
            except Exception:  # noqa: BLE001 — a malformed key is not a torn store
                continue
            if not present:
                # ABSENT, not broken — and the distinction is a security boundary. A record naming a kuri
                # this store never held is filable TODAY (`ingest_filer` passes `params` verbatim and
                # validates no kuri), so refusing the whole queue for it would hand any seated member a
                # GC KILL SWITCH — while buying nothing, because the bytes are already gone: there is
                # nothing to protect and nothing to lose. Keep the bare kuri and carry on. Refusal is for
                # a walk that STARTS and cannot finish, which is the 33-to-3 collapse this exists for.
                continue
            try:
                keep |= tree_closure(store, root, home_book_uuid=target, _blobs=blobs)
            except Exception as e:  # noqa: BLE001 — re-raised; a partial set must never reach a sweep
                raise PullRequestProtectionError(
                    f"could not FINISH walking {root} for PR #{params.get('pr_number')} of book "
                    f"{target}: {e}. The walk started and broke partway, so the protection set is "
                    f"incomplete — refusing to hand a partial set to a sweep, because a caller cannot "
                    f"tell one from a complete one and the difference is deleted proposals. (An entirely "
                    f"ABSENT root is tolerated; this is a root whose closure is TORN.)") from e
    return keep | blobs


def sweep_orphans(store, anchored_roots, candidates, *, protect=()) -> list[str]:
    """Reachability GC: delete any `candidate` kuri NOT reachable from an anchored root — a pushed fragment
    for a root that was never anchored (a rebased/failed attempt or a misbehaving actant). Safe because
    content is content-addressed: anything reachable is re-fetchable, anything orphaned is unreferenced.
    `candidates` is the explicit set to consider (e.g. recently staged kuris); `protect` keeps extras (e.g.
    recent commit history). TTL/age is the caller's policy.

    ⚠️ **AN OPEN PULL REQUEST'S TIP IS NOT REACHABLE FROM ANY ANCHORED ROOT.** A proposal IS content
    pushed without flipping main, so this walk cannot see it, and `candidates` — "recently staged
    kuris" — is exactly what a proposal looks like. Any caller on a book that accepts pull requests MUST
    pass `protect=open_pull_request_closure(store, inventory.list_pull_requests(target_book=<book>))`,
    or it will delete the tips of every PR awaiting review and leave their records attesting kuris that
    resolve to nothing. That call can RAISE `PullRequestProtectionError` when a proposal's closure is
    torn — a caller that swallows it is back to sweeping with partial protection, which is the failure
    it exists to prevent. This function cannot enforce that itself — it is handed a candidate set and has
    no way to know which book it came from — so the obligation is the caller's and is stated here
    because this docstring is what a caller reads."""
    keep = set(protect)
    for r in anchored_roots:
        keep |= tree_closure(store, r)
    orphans = [k for k in candidates if k not in keep and store.has(k)]
    for k in orphans:
        store.delete(k)
    return sorted(orphans)
