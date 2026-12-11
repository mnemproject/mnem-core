"""THE on-chain commit tail — one policy-aware sequence, shared by every anchor path.

Extracted out of `bootstrap.stack.Stack` so BOTH the Stack anchor paths (`anchor_book`,
`commit`, checkpoint, `drain_chain_writes`, `anchor_book_delta`) AND the inventory /
request-book path (`physical.inventory.PrincipalBook.anchor`) land a commit the same way,
instead of the request book hand-rolling a pre-v5 lock+add_arikuri ceremony of its own.

Everything here is a FREE FUNCTION taking the chain client (`content.archiver.Mnembook`)
as its first argument — the tail has no writer-object state, so there is nothing to inherit.
`content` already depends on `mnembook` (see `content.archiver.Mnembook`), so this is a
content-internal lift with no new layering edge; `physical → bootstrap` would have been an
inversion, which routing through `content` avoids.

VERIFY CALLBACK: the store-durability check (the split's "never attest an intermediate the
store can't serve") is a passed-in `verify(store, kuris, *, book_uuid=None, root=None)`
callable. Stack passes its master-gated `_verify_blobs_stored`; a self-master caller (a
single-store inventory book) passes None and gets `default_store_verify` (a plain local
existence check). This keeps Stack's master-durability gate out of `content`.
"""

from typing import Any, Callable, Optional

# The commit+root the pallet writes on top of a batch's `arikuris` — reserve this much of the
# per-commit bound (`MAX_ARIKURIS_PER_COMMIT`) as headroom so a full batch never overflows.
COMMIT_ROOT_HEADROOM = 2


def _max_arikuris_per_commit() -> int:
    """The pallet's per-commit arikuri bound, read from the chain client AT CALL TIME — so a test
    that monkeypatches `mnembook.client.MAX_ARIKURIS_PER_COMMIT` (the live knob for the split path)
    sees the current value. `content` keeps NO hard chain dependency, so fall back to the pallet
    default when `mnembook` is absent (a content-only env — where `supports_batch_commit` is False,
    so this bound is never actually consulted for a routing decision)."""
    try:
        from .mnembook.client import MAX_ARIKURIS_PER_COMMIT
        return MAX_ARIKURIS_PER_COMMIT
    except Exception:  # noqa: BLE001 — mnembook not installed in this env; use the pallet default
        return 2048


def channel_commit_policy(chain: Any, channel_id: int) -> dict:
    """The channel's `ChannelCommitPolicy` (metarium v6 struct, version-compat derived by the
    client reader) — read ONCE per commit by every anchor path:
    `{"granularity": "Minimal"|"Content"|"Detailed"|"AdHoc", "authorized_committer",
    "max_anchor_lag"}`. A v5 chain derives `True → AdHoc / False → Minimal`; a pre-v5 chain or
    a fake without the read is `AdHoc` every-actant (the legacy default)."""
    reader = getattr(chain, "channel_commit_policy", None)
    if reader is not None:
        return reader(channel_id)
    allowed = getattr(chain, "channel_adhoc_arikuri_allowed", lambda _c: True)(channel_id)
    return {"granularity": "AdHoc" if allowed else "Minimal",
            "authorized_committer": None, "max_anchor_lag": None}


def adhoc_arikuri_allowed(chain: Any, channel_id: int) -> bool:
    """The v5 routing bool, DERIVED from the v6 policy struct (`granularity != Minimal`).
    False = COMMIT+ROOT-ONLY: standalone `add_arikuri` is rejected on-chain
    (`AdHocArikuriRejected`), leaves are NOT individually attested (they are reachable from the
    anchored root — the thin trust model), and the commit is the SINGLE lock-free
    `update_custodian_metadata` (the pallet writes commit+root itself, atomically with the CAS).
    True (the default; also any pre-v5 chain or a fake client without the read) = the batch or
    legacy locked path."""
    return channel_commit_policy(chain, channel_id)["granularity"] != "Minimal"


def batch_commit_capable(chain: Any, channel_id: int) -> bool:
    """True iff this channel's commit can ride ONE batch extrinsic (call 34): the channel is
    ad-hoc AND the live chain exposes the v5 batch call (client feature probe). Anchor paths use
    this to decide whether leaves ship inside the commit (batch) or standalone (legacy)."""
    return (adhoc_arikuri_allowed(chain, channel_id) and
            getattr(chain, "supports_batch_commit", lambda: False)())


_READ_HEAD = object()   # sentinel: `stable_commit_head` reads the head from the chain itself


def stable_commit_head(chain: Any, channel_id: int, store: Any, *, head: Any = _READ_HEAD,
                       known: Any = None) -> Any:
    """The commit-thread head to chain a new commit's `previous_commit_kuri` off — the on-chain
    head with any leftover SPLIT INTERMEDIATES skipped. A `_split_commit_root` intermediate is a
    no-op-root attestation commit (`root_kuri == from_root_kuri` — the split holds the base while
    landing a slice) and each one ADVANCES the commit-thread head (the F1 premise; confirm live
    with the split-stage live load test). So a PARTIAL-split crash leaves an
    intermediate AS the head; a caller that then read the raw head would build its
    `previous_commit_kuri` (and thus its whole commit) off it, reshaping the commit the re-drive
    rebuilds AND every intermediate the split reseeds from it → orphaned commit yObjs accrue on
    every retry. Walking the raw head back past those intermediates to the last
    root-ADVANCING commit removes THAT source of drift, so the caller's commit — and the whole
    split — is byte-stable across a re-drive for the part this function controls.

    ⚠ IT IS NOT THE ONLY SOURCE, and this docstring used to claim the outcome flatly ("re-lands are
    idempotent no-ops (no orphans)"). A SIGNED commit is never byte-stable: sr25519 signing is
    randomized — measurably, five distinct signatures over identical bytes — so a rebuilt signed
    commit hashes differently however stable its body is, and `stack.anchor_book` has passed a
    `signer` all along. `Databook.anchor` now does too. So for every signed path the guarantee here
    is the weaker and still worthwhile one: the commit's BODY does not drift, and the orphan is one
    commit blob per retry rather than a reshaped split. Do not build dedupe on a commit kuri being
    reproducible.

    Identical to `channel_commit_head` on any resting channel (a real head advances the root, so
    the walk stops immediately). Best-effort: an unreadable head yObj (a drained/remote row not in
    `store`) or a cycle stops the walk and returns the head reached — never worse than the raw
    head. `store` is the book's content store (the intermediates were `store.put` at split time)."""
    import json as _json

    # `head` / `known`: a caller that already read the commit thread in its one anchor-state read passes
    # the head, and the commits it landed itself as `known` ({kuri: commit dict}) — so neither the head
    # nor a commit this process just wrote costs a round trip.
    if head is _READ_HEAD:
        head = chain.channel_commit_head(channel_id)
    known = known or {}
    seen: set = set()
    while head and head not in seen:
        seen.add(head)
        c = known.get(head)
        if c is None:
            try:
                c = _json.loads(bytes(store.get(head)).decode("utf-8"))
            except Exception:  # noqa: BLE001 — can't read it (drained/remote): trust the raw head
                break
        # a real commit ADVANCES the root (root_kuri != from_root_kuri); a split intermediate HOLDS
        # it (equal, both the base). A genesis commit omits from_root_kuri (None != root) → real.
        if c.get("root_kuri") != c.get("from_root_kuri"):
            break
        head = c.get("previous_commit_kuri")
    return head


#: How far back `freshen_verdict` walks the anchored commit thread before it answers "can't judge". With the
#: memo, a reader walks only the commits that landed since it last judged the same local root, and a bound
#: verdict is itself remembered — so the bound costs a walk once per (local root, head), not per call.
BEHIND_WALK_MAX = 256

_LOG = __import__("logging").getLogger("mnem.content.commit_root")
_COMMIT_CACHE_MAX = 1024


def freshen_memo(repository: Any) -> Any:
    """The per-process freshen memo, kept ON the lookup-path repository object — so it is shared by every book
    a stack opens over that repository, and outlives the per-call `PrincipalBook`s a warm instance builds. None
    (judge from scratch every time) without a repository, or for one that refuses an attribute.

    It holds, per book uuid (all keyed so no entry can be confused with another):
      ("obs", book)   — the last CHAIN observation: (stable head,). Chain facts only.
      ("gen", book)   — bumped whenever "obs" changes; lets a caller that read the chain OUTSIDE the lock
                        notice a newer observation and re-read inside it (`read_chain_tip`).
      ("prov", book)  — PROVENANCE: (root, stable head observed when it was written) for the last root THIS
                        process produced through a `TreeBook` write. Never set by a load or a read.
      ("v", book)     — the last walk verdict: (local root, head walked from, True|False|"bound").
      ("lock", book)  — a re-entrant lock serialising this book's freshen.
      "commits"       — parsed commit yObjs by kuri (immutable, content-addressed), bounded.
    Nothing in it records a local root as fresh on the strength of where a repository says the book is —
    the B1 lesson: a projection root of unknown provenance must be JUDGED, never trusted."""
    if repository is None:
        return None
    memo = repository.__dict__.get("_mnem_freshen_memo") if hasattr(repository, "__dict__") else None
    if memo is None:
        try:
            memo = {}
            repository._mnem_freshen_memo = memo
        except Exception:  # noqa: BLE001 — a slotted/frozen repository: run without a memo
            return None
    return memo


def freshen_lock(repository: Any, book_uuid: str) -> Any:
    """The re-entrant lock serialising one book's freshen on this repository (a no-op context without a
    memo). Re-entrant because a freshen can legitimately re-enter `_book` on the same thread."""
    import contextlib
    import threading
    memo = freshen_memo(repository)
    if memo is None:
        return contextlib.nullcontext()
    return memo.setdefault(("lock", book_uuid), threading.RLock())


def note_local_write(repository: Any, book_uuid: str, root_kuri: Any) -> None:
    """Record that THIS process produced `root_kuri` for `book_uuid` through a `TreeBook` write (cascade),
    against the chain head it last observed. The ONLY way a root earns the "own work" short-circuit."""
    memo = freshen_memo(repository)
    if memo is None or not root_kuri:
        return
    obs = memo.get(("obs", book_uuid))
    memo[("prov", book_uuid)] = (root_kuri, obs[0] if obs else None)


def note_anchored(repository: Any, book_uuid: str, root_kuri: Any, commit_kuri: Any, *,
                  observe: bool = True) -> None:
    """An anchor of `root_kuri` LANDED as `commit_kuri`. Provenance means "my UNANCHORED work", so it ends here
    for that root (a later write by this process sets it again); and the landed commit is now the head this
    process has observed. Without this, a revert of our own ANCHORED work read as a rewind under unanchored
    work — `ProjectionConflict` on every read until restart."""
    memo = freshen_memo(repository)
    if memo is None:
        return
    prov = memo.get(("prov", book_uuid))
    if prov is not None and prov[0] == root_kuri:
        memo.pop(("prov", book_uuid), None)
    # `observe=False` for a commit that did not move the root (a split's attestation): never the STABLE head
    if observe and commit_kuri and memo.get(("obs", book_uuid), (None,))[0] != commit_kuri:
        memo[("obs", book_uuid)] = (commit_kuri,)
        memo[("gen", book_uuid)] = memo.get(("gen", book_uuid), 0) + 1


def forget_local_write(repository: Any, book_uuid: str) -> None:
    """End this process's provenance for `book_uuid` — the work it described is being discarded."""
    memo = freshen_memo(repository)
    if memo is not None:
        memo.pop(("prov", book_uuid), None)


def note_load(repository: Any, book_uuid: str, root_kuri: Any) -> None:
    """A `TreeBook` loaded `root_kuri`. Loading our OWN last write back (a `resume` in a later session of
    this process) keeps its provenance; loading anything else ends it — a loaded root is not our work."""
    memo = freshen_memo(repository)
    if memo is None:
        return
    prov = memo.get(("prov", book_uuid))
    if prov is not None and prov[0] != root_kuri:
        memo.pop(("prov", book_uuid), None)


class ProjectionConflict(RuntimeError):
    """The chain's commit thread was REWOUND (a head-moving revert — or an RPC node answering behind its own
    earlier answer, which looks identical in one read) underneath unanchored work THIS process wrote.

    Neither silent outcome is safe: dropping the work loses it, and keeping it means the next anchor carries
    the abandoned (reverted) content straight back onto the chain on top of the revert. So the freshen
    REFUSES, leaves the work and its own observation untouched, and says how to decide. A lagging node clears
    on the next read once it catches up; a genuine revert stays refused until the work is discarded. For an
    OPERATOR that means restarting the instance — a server/console instance keeps its projection in memory, so
    a restart is the discard (there is no console action for it yet). In-process callers can use
    `Databook.refresh()` or `Stack.discard_unanchored(book_uuid, channel_id)`. Only work this process has NOT
    anchored can trigger it: a landed anchor ends provenance (`note_anchored`)."""

    def __init__(self, message: str, *, book_uuid: Any, local_root: Any, chain_root: Any) -> None:
        super().__init__(message)
        self.book_uuid, self.local_root, self.chain_root = book_uuid, local_root, chain_root


def read_chain_tip(chain: Any, channel_id: int, memo: Any = None, memo_key: Any = None) -> tuple:
    """`(raw_head, root, generation)` — the chain reads a freshen needs, done OUTSIDE its lock (so concurrent
    readers do not serialise on RPC latency). HEAD FIRST, then root: an anchor landing between the two reads
    can only make the root newer. `generation` is this book's observation counter at read time: if another
    freshen recorded a newer observation before this one takes the lock, `tip_is_current` says so and the
    caller re-reads inside the lock rather than act on a tip older than what the memo already knows."""
    gen = memo.get(("gen", memo_key), 0) if memo is not None else 0
    read_head = getattr(chain, "channel_commit_head", None)
    raw_head = read_head(channel_id) if read_head is not None else None
    read_root = getattr(chain, "channel_custodian_metadata", None)
    root = read_root(channel_id) if read_root is not None else None
    return raw_head, root, gen


def tip_is_current(memo: Any, memo_key: Any, tip: tuple) -> bool:
    return memo is None or memo.get(("gen", memo_key), 0) == tip[2]


def freshen_verdict(chain: Any, channel_id: int, store: Any, local_root: Any, *, memo: Any = None,
                    memo_key: Any = None, tip: Any = None, max_commits: int = BEHIND_WALK_MAX) -> tuple:
    """`(anchored_root, behind)` — the chain's current root, and whether `local_root` (this process's projection
    of the book) is a STALE copy that root should replace. Shared by `Databook._ensure_current` and
    `Stack._book`, which hold `freshen_lock` around it and pass a `tip` from `read_chain_tip` (read outside
    the lock, re-read inside it when `tip_is_current` says another freshen got there first). `memo_key` is
    the book uuid. Raises `ProjectionConflict` — never silently drops or keeps our own work there.

    A projection can be BEHIND (a warm instance whose in-memory repository last saw an older root while another
    instance anchored) or legitimately AHEAD (a pending tail, filed-not-anchored work).
    Replacing an ahead projection silently drops work, so `behind` needs POSITIVE evidence; anything this cannot
    judge keeps the projection, with a WARNING, and is never remembered as a verdict.

      1. HEAD FIRST, then root (`read_chain_tip`). The head is normalised to the STABLE head
         (`stable_commit_head`): a split's no-op intermediates sit BESIDE the previous-commit chain.
      2. Equal roots, or no local root: in sync.
      3. A REWOUND THREAD — STRUCTURE, never seq (seqs are not monotonic: writers that cannot read the head
         commit fall back to 0 or a local count). The stable head this process last observed, P, is no longer
         an ancestor of the current head: walking back from the head reaches a PROPER ANCESTOR of P without
         passing P (`_rewound`; a head-moving revert lands on an ancestor of P, so this is a few reads).
           · local root is OUR unanchored work (provenance) → `ProjectionConflict`, nothing changed;
           · otherwise → behind (the custodian revert tool, `versions.revert_to_previous_root_kuri`).
         Without an observation (a cold process) a rewind is invisible — see LIMITS.
      4. OWN WORK — PROVENANCE, never position: `local_root` is the root this process last wrote (`TreeBook`
         write → `note_local_write`). Head unmoved since that write → kept, no walk (this keeps a local unfile
         that lands byte-identically on an older anchored root). Head moved → only the commits SINCE the write
         are walked: our root among them → anchored and moved past → behind; otherwise still ahead → kept.
      5. Anything else (a root read or loaded from the repository — possibly stale, e.g. a thread that read the
         projection before another thread reloaded it): WALK back from the head; found as a commit's root or
         CAS base → behind. The last verdict for the same local root is reused (the walk stops at the head it
         was judged from); a bound verdict is remembered too, logged once when computed.

    LIMITS (documented, not handled): a process restarting with a PERSISTED projection (sqlite) has no
    observation and no provenance — it cannot see a head-rewinding revert, and its own unanchored unfile that
    landed on an older anchored root is judged stale. An RPC node lagging its own earlier answer is
    indistinguishable from a revert in one read: a non-own root follows it and heals on the next read; our own
    work is refused, never dropped. The lock serialises FRESHENS only — a writer filing on a held
    `TreeBook` concurrently with a freshen of the same book is not covered (true before this change too).
    A raising chain read propagates."""
    raw_head, anchored, _gen = tip if tip is not None else read_chain_tip(chain, channel_id, memo, memo_key)
    if not anchored:
        return anchored, False

    commits = memo.setdefault("commits", {}) if memo is not None else {}

    def load(kuri: Any) -> Any:
        c = commits.get(kuri)
        if c is None:
            import json as _json
            try:
                c = _json.loads(bytes(store.get(kuri)).decode("utf-8"))
            except Exception as exc:  # noqa: BLE001 — unreadable (drained/remote/5xx): cannot judge
                _LOG.warning("freshen: commit %s on ch%s is unreadable (%s: %s) — cannot judge whether the "
                             "local projection %s is stale; keeping it", kuri, channel_id,
                             type(exc).__name__, exc, local_root)
                return None
            if len(commits) >= _COMMIT_CACHE_MAX:
                commits.clear()
            commits[kuri] = c
        return c

    head = stable_commit_head(chain, channel_id, store, head=raw_head, known=commits) if raw_head else None
    head_c = load(head) if head else None
    obs = memo.get(("obs", memo_key)) if memo is not None else None

    def observe() -> None:
        if memo is not None and head and head_c is not None and (obs is None or obs[0] != head):
            memo[("obs", memo_key)] = (head,)
            memo[("gen", memo_key)] = memo.get(("gen", memo_key), 0) + 1

    if not local_root or local_root == anchored:                                 # 2
        if memo is not None and local_root:
            prov = memo.get(("prov", memo_key))
            if prov is not None and prov[0] == local_root:
                # our root IS the chain root: it got anchored (here or by a drain / delta anchor / another
                # instance) — no longer unanchored work. `note_anchored` covers the landed sites directly.
                memo.pop(("prov", memo_key), None)
        observe()
        return anchored, False
    if not head:
        _LOG.warning("freshen: ch%s has root %s but no readable commit head — cannot judge whether the local "
                     "projection %s is stale; keeping it", channel_id, anchored, local_root)
        return anchored, False
    if head_c is None:
        return anchored, False                     # unreadable head (logged by load)

    prov = memo.get(("prov", memo_key)) if memo is not None else None
    own = prov is not None and prov[0] == local_root

    rewound = _rewound(obs[0], head, load, max_commits, channel_id) if obs is not None else False
    if rewound is True:                                                           # 3
        if own:
            raise ProjectionConflict(
                f"book {memo_key}: the ch{channel_id} commit thread no longer contains head {obs[0]} — it was "
                f"rewound to {head} (a head-moving revert; or an RPC node answering behind its own earlier "
                f"answer, which this read cannot tell apart). This process holds UNANCHORED work at "
                f"{local_root} built on the abandoned thread. Dropping it would lose it; keeping it would anchor "
                f"the reverted content back over the revert. Nothing was changed. If this is RPC lag, the next "
                f"read clears it. If it is a revert: RESTART this instance to discard the unanchored work (a "
                f"server/console instance keeps its projection in memory), then re-file anything still wanted "
                f"on {anchored}. (In-process: Databook.refresh() or Stack.discard_unanchored.)",
                book_uuid=memo_key, local_root=local_root, chain_root=anchored)
        _LOG.warning("freshen: the ch%s commit thread was REWOUND (head %s is not a descendant of %s, which "
                     "this process observed) — loading the chain root %s over the local projection %s",
                     channel_id, head, obs[0], anchored, local_root)
        observe()
        return anchored, True
    if rewound is not None:
        observe()       # a rewind check that could NOT judge (a failed read) must not erase its own evidence

    if own:                                                                       # 4
        if prov[1] == head:
            return anchored, False
        found = _walk(head, local_root, load, max_commits, stop_at=prov[1], channel_id=channel_id)
        return anchored, found is True

    verdict = memo.get(("v", memo_key)) if memo is not None else None             # 5
    prior = verdict[1:] if verdict is not None and verdict[0] == local_root else None
    found = _walk(head, local_root, load, max_commits, prior=prior, channel_id=channel_id)
    if found is None:
        return anchored, False                     # cannot judge (logged), not remembered
    if memo is not None:
        memo[("v", memo_key)] = (local_root, head, found)
    return anchored, found is True


def _walk(head: Any, local_root: Any, load: Callable, max_commits: int, *, stop_at: Any = None,
          prior: Any = None, channel_id: Any = None) -> Any:
    """Walk back from `head` by `previous_commit_kuri` looking for `local_root` as a commit's root or CAS
    base. → True (found), False (genesis or `stop_at` reached without it), "bound" (gave up — a remembered
    keep), or None (cannot judge: unreadable commit or cycle — never remembered). `prior` = (head, verdict)
    from an earlier walk for the same local root: reaching that head returns that verdict."""
    seen: set = set()
    cursor = head
    while cursor and cursor not in seen:
        if prior is not None and cursor == prior[0]:
            return prior[1]
        if stop_at is not None and cursor == stop_at:
            return False
        if len(seen) >= max_commits:
            _LOG.warning("freshen: walked %d anchored commits on ch%s without finding root %s — cannot judge, "
                         "keeping the local projection (remembered for this head)", max_commits, channel_id,
                         local_root)
            return "bound"
        seen.add(cursor)
        c = load(cursor)
        if c is None:
            return None
        if local_root in (c.get("root_kuri"), c.get("from_root_kuri")):
            return True
        cursor = c.get("previous_commit_kuri")
    if cursor:
        _LOG.warning("freshen: commit-thread cycle at %s on ch%s — cannot judge; keeping the local projection",
                     cursor, channel_id)
        return None
    return False


def _rewound(prev_head: Any, head: Any, load: Callable, max_commits: int, channel_id: Any) -> Any:
    """STRUCTURAL evidence that `prev_head` (a stable head this process observed) is no longer an ancestor of
    `head`. Walks back from `head` and, in lockstep, from `prev_head`'s parent. The thread is linear, so a head
    that descends from `prev_head` meets `prev_head` before any of its proper ancestors: meeting `prev_head`
    → False; meeting a PROPER ANCESTOR of `prev_head` first → True (rewound). A head-moving revert lands on an
    ancestor of `prev_head`, so this ends in a few reads whatever the book's length. Seq is not used: it is not
    monotonic along the thread (writers fall back to 0 or a local count when the head commit is unreadable).
    Reaching genesis without meeting `prev_head` (every read succeeded) is a rewind. That also fires on a
    broken previous-commit link (a writer bug) or a book re-bound to a new channel (the memo is keyed by book
    uuid); for our own unanchored work that is a sticky refusal — accepted as the safer side.
    → None (cannot judge: unreadable commit, bound, both walks exhausted without meeting) — logged."""
    if head == prev_head:
        return False
    pc = load(prev_head)
    if pc is None:
        return None
    from_head, ancestors_of_prev = set(), set()
    h, p = head, pc.get("previous_commit_kuri")
    for _ in range(max_commits):
        if not h and not p:
            break
        if h:
            if h == prev_head:
                return False
            if h in ancestors_of_prev:
                return True
            from_head.add(h)
            c = load(h)
            if c is None:
                return None
            h = c.get("previous_commit_kuri")
            if not h:
                return True     # the head's whole thread, read in full, never contains prev_head
            if h in from_head:
                return None     # a cycle: cannot judge
        if p:
            if p in from_head:
                return True
            ancestors_of_prev.add(p)
            c = load(p)
            if c is None:
                return None
            p = c.get("previous_commit_kuri")
    _LOG.warning("freshen: could not establish whether ch%s head %s descends from observed head %s — not "
                 "treating it as a rewind", channel_id, head, prev_head)
    return None


def default_store_verify(store: Any, kuris: Any, *, book_uuid: Any = None,
                          root: Any = None) -> None:
    """The content-layer default VERIFY-AFTER-WRITE: every kuri about to be attested on-chain must
    have a durable blob in the passed store. Plain local existence check (no master-durability
    gate — that is a Stack concern, injected via the `verify` param). A self-master book (one
    store) needs only this; its `store.put` was synchronous, so this is near-tautological but
    keeps the "never attest what the store can't serve" invariant honest across the split."""
    check = getattr(store, "verify_stored", None) or store.has
    missing = [k for k in kuris if k and not check(k)]
    if missing:
        raise RuntimeError(f"verify-after-write: {len(missing)} blob(s) not durable in the store "
                           f"(first: {missing[0][:24]}…) — refusing to attest them on-chain")


def commit_root(chain: Any, channel_id: int, *, from_root: Any, to_root: str,
                commit_kuri: str, commit_size: int, signer: Any,
                leaf_kuris: Any = (), riders: Any = (), folder_kuris: Any = (),
                lock_already_held: bool = False, book_uuid: Any = None, store: Any = None,
                verify: Optional[Callable] = None, policy: Optional[dict] = None) -> Any:
    """THE on-chain commit tail every anchor path shares — one policy-aware sequence instead of
    six hand-rolled copies. Verify-after-write (store durability) is the CALLER's job before
    invoking (the chain must only attest what the store durably holds); this helper owns the
    chain sequence. Reads the channel's `ChannelCommitPolicy` ONCE (v6 struct; derived on
    older chains) and routes on it:

    1. `Minimal` (commit+root-only): ONE lock-free `update_custodian_metadata` — the pallet
       writes commit+root itself, atomically with the from_kuri CAS (verify-before-CAS lives
       inside the dispatch; a stale base lands NOTHING). Leaves are NOT attested (reachable
       from the root — the thin trust model); riders are refused (a rider is ad-hoc
       attestation BY PURPOSE).
    2. `Content`/`Detailed`/`AdHoc`, batch fits (≤ MaxArikurisPerCommit): ONE lock-free
       `update_custodian_metadata_with_arikuris` carrying leaves+riders — plus, on `Detailed`
       only, the changed FOLDER list-yObjs (`folder_kuris` — callers pass them; the other
       tiers ignore them); the pallet adds commit+root and CAS-advances atomically. Per-kuri
       writes idempotent.
    3. Oversized batch on a call-34 chain: SPLIT-DON'T-LOCK — `_split_commit_root` lands k
       chained lock-free call-34 commits, each ≤ MaxArikurisPerCommit, the LAST carrying the
       final root. Needs `book_uuid` + `store` (to file the intermediate commit yObjs) and a
       non-empty base (`from_root`).
    4. `AdHoc` legacy (pre-v5 chain only): the locked path — lock → `add_arikuri` each
       (idempotent) → VERIFY-BEFORE-CAS (bounded `has_arikuri` queries) →
       `update_custodian_metadata(release_lock=True)`; lock released on ANY failure.
       `lock_already_held=True` = the caller took (and manages) the lock.
       `Content`/`Detailed` can NEVER take this path (standalone `add_arikuri` is rejected at
       dispatch): when the split's preconditions fail there, this raises with the remedy.

    SINGLE-COMMITTER (any tier): when the policy names an `authorized_committer` and this
    signer isn't it, fail FAST with the PR route named — the chain would reject every call
    with `NotAuthorizedCommitter` anyway (STRICT: even the custodian bounces).

    `verify` is the store-durability callback used by the split (Stack's master-gated
    `_verify_blobs_stored`, or the local `default_store_verify` when None).

    Returns the last chain receipt seen (an arikuri add's, for best-effort block mining), or
    None on the single-extrinsic modes. Concurrency: in every mode the chain's CAS is the final
    wall — a raced writer surfaces `ChannelCustodianMetadataMismatch`, never a clobber."""
    # `policy`: a caller that already read `Channels[ch]` in its one anchor-state read passes it.
    policy = policy if policy is not None else channel_commit_policy(chain, channel_id)
    granularity = policy["granularity"]
    committer = policy.get("authorized_committer")
    signer_address = getattr(signer, "ss58_address", signer)
    if committer and signer_address != committer:
        raise RuntimeError(
            f"channel {channel_id} is single-committer (authorized committer {committer}) and "
            f"this signer ({signer_address}) is not it — the chain rejects every root advance "
            f"with NotAuthorizedCommitter. Push via a kilai fork + pull_request in the request "
            f"book, or have the custodian reassign the committer (call 35).")
    if granularity == "Minimal":
        if riders:
            raise RuntimeError(
                f"channel {channel_id} is commit+root-only (granularity Minimal) but this "
                f"commit carries {len(list(riders))} rider arikuri(s) — riders need per-blob "
                f"attestation; use a batching tier or flip the policy (custodian/configurator).")
        chain.update_custodian_metadata(
            channel_id, from_kuri=from_root or "", to_kuri=to_root, commit_kuri=commit_kuri,
            commit_receipt=None, commit_size=commit_size, release_lock=False, signer=signer)
        return None

    batch = list(leaf_kuris)
    batch += [r for r in riders if r not in batch]
    if granularity == "Detailed":                      # folder list-yObjs ride on Detailed only
        batch += [f for f in folder_kuris if f not in batch]
    supports_batch = getattr(chain, "supports_batch_commit", lambda: False)()
    # The USABLE batch = the pallet bound minus headroom for the commit+root the pallet writes on
    # top of `arikuris` (COMMIT_ROOT_HEADROOM). Floor to the raw bound when it is already ≤ the
    # headroom (test/degenerate configs like MAX=2) so a small bound still slices at ≥1.
    max_arikuris = _max_arikuris_per_commit()          # read at CALL time — the split test's knob
    usable = (max_arikuris - COMMIT_ROOT_HEADROOM
              if max_arikuris > COMMIT_ROOT_HEADROOM else max_arikuris)
    if supports_batch and 0 < usable and len(batch) <= usable:
        chain.update_custodian_metadata_with_arikuris(
            channel_id, from_kuri=from_root or "", to_kuri=to_root, commit_kuri=commit_kuri,
            arikuris=batch, commit_size=commit_size, release_lock=False, signer=signer)
        return None
    if supports_batch and from_root and store is not None and book_uuid and usable > 0:
        # SPLIT-DON'T-LOCK: the oversized degradation on a call-34 chain — k chained lock-free
        # commits, never the lock (which is now pre-v5-only).
        return _split_commit_root(
            chain, channel_id, from_root=from_root, to_root=to_root, commit_kuri=commit_kuri,
            commit_size=commit_size, signer=signer, batch=batch, book_uuid=book_uuid,
            store=store, max_batch=usable, verify=verify)
    if granularity in ("Content", "Detailed"):
        # batch-only tiers: standalone add_arikuri is rejected at dispatch, so the locked
        # fallback below cannot land this commit — name the failed split precondition instead.
        why = ("the chain lacks call 34" if not supports_batch else
               "an oversized FIRST anchor has no base root for the split's intermediate "
               "commits to hold — seed the book with a smaller first commit (or checkpoint "
               "early)" if not from_root else
               "the caller passed no book_uuid/store split context")
        raise RuntimeError(
            f"channel {channel_id} (granularity {granularity}) needs a batch commit but this "
            f"one carries {len(batch)} kuris (> MaxArikurisPerCommit) and cannot split: {why}.")

    # legacy locked path (pre-v5 chain / an unsplittable oversized batch; AdHoc only)
    if not lock_already_held:
        chain.request_commit_lock(channel_id, signer=signer)
    try:
        receipt = None
        for kuri in batch:
            # idempotent: a crash-recovery re-drive re-files the same content-addressed kuris —
            # ArikuriAlreadyAdded is the post-condition, not a wedge.
            receipt = chain.add_arikuri(kuri, channel_id, signer=signer,
                                        idempotent=True) or receipt
        receipt = chain.add_arikuri(commit_kuri, channel_id, signer=signer,
                                    idempotent=True) or receipt
        chain.add_arikuri(to_root, channel_id, signer=signer,  # to_kuri must be an arikuri
                          idempotent=True)
        # VERIFY-BEFORE-CAS via bounded point queries: don't advance the root unless every kuri
        # this commit attests is actually anchored — the drain_chain_writes wall.
        expected = set(batch) | {commit_kuri, to_root}
        not_anchored = [k for k in expected if not chain.has_arikuri(k, channel_id)]
        if not_anchored:
            raise RuntimeError(f"verify-before-CAS: {len(not_anchored)} arikuri(s) not anchored for "
                               f"commit {commit_kuri[:14]}… — not advancing the root")
        chain.update_custodian_metadata(
            channel_id, from_kuri=from_root or "", to_kuri=to_root, commit_kuri=commit_kuri,
            commit_receipt=receipt, commit_size=commit_size, release_lock=True, signer=signer)
        return receipt
    except Exception:
        if not lock_already_held:
            try:
                chain.release_commit_lock(channel_id, signer=signer)
            except Exception:  # noqa: BLE001 — best-effort; a stuck lock is recoverable via force-release
                pass
        raise


def _split_commit_root(chain: Any, channel_id: int, *, from_root: str, to_root: str,
                       commit_kuri: str, commit_size: int, signer: Any, batch: list,
                       book_uuid: str, store: Any, max_batch: int,
                       verify: Optional[Callable] = None) -> Any:
    """SPLIT-DON'T-LOCK: land an
    oversized batch as k CHAINED lock-free call-34 commits, each ≤ `max_batch` kuris, the LAST
    carrying the caller's commit + the final root. The k-1 intermediates are HONEST attestation
    commits, not invented roots: each is a real commit yObj (filed in the store, verified
    durable, chained via `previous_commit_kuri`) whose `root_kuri` is the BASE root — the tree
    the chain actually serves until the final call — whose `documents`/`changed` are the slice
    of the final commit's manifest it attests, and whose summary names the commit it splits.

    Root movement: NONE until the last call (`to_kuri = from_root` on every intermediate — the
    pallet's CAS passes on the unmoved base and re-writing the base root's arikuri is an
    idempotent no-op), then ONE base→final advance carrying the caller's commit. A concurrent
    writer landing mid-sequence moves the root, the next call fails
    `ChannelCustodianMetadataMismatch`, and the caller's rebase loop retries — already-landed
    slices re-land as idempotent no-ops.

    Seeds `prev` from the STABLE pre-split point (the caller commit's own previous_commit_kuri,
    recorded at build time) rather than the live commit head, falling back to `stable_commit_head`
    (which walks the moved head back PAST the leftover no-op-root intermediates) for a drained row
    with no local manifest — so `final` (and thus `prev` and every slice) rebuilds with the same BODY.

    ⚠ NOT the same KURI, and this docstring said "byte-identically … the SAME intermediates
    idempotently" for long enough to be worth correcting rather than deleting. These intermediates are
    built WITH a signer (below), and sr25519 signing is randomized — measurably, five distinct
    signatures over identical bytes. So a partial-split re-drive rebuilds every intermediate under a NEW
    kuri: the bodies are stable, the identities are not, and a re-land stores k-1 fresh blobs rather than
    re-landing the same ones. What `stable_commit_head` buys is that the SHAPE of the split does not
    drift — which is the part that mattered — not that the re-drive is a no-op."""
    import json as _json

    from .commit import build_commit
    from .tree import canonical_json

    verify = verify or default_store_verify
    slices = [batch[i:i + max_batch] for i in range(0, len(batch), max_batch)]
    k = len(slices)
    try:      # the final commit's manifest — sliced so each intermediate documents ITS kuris
        final = _json.loads(bytes(store.get(commit_kuri)).decode("utf-8"))
    except Exception:  # noqa: BLE001 — no local manifest (a drained row): slices go undocumented
        final = {}
    docs_by_kuri: dict = {}
    for d in final.get("documents") or ():
        if d.get("kuri"):
            docs_by_kuri.setdefault(d["kuri"], []).append(dict(d))
    folders_by_kuri: dict = {}
    for c in final.get("changed") or ():
        if c.get("kuri"):
            folders_by_kuri.setdefault(c["kuri"], []).append(dict(c))
    prev = final.get("previous_commit_kuri") or stable_commit_head(chain, channel_id, store)
    chain_size = chain.channel_commit_size(channel_id)   # unmoved until the final call
    for i, sl in enumerate(slices[:-1], start=1):
        c = build_commit(
            seq=i, from_root=from_root, to_root=from_root, previous_commit_kuri=prev,
            documents=[row for kuri in sl for row in docs_by_kuri.get(kuri, ())],
            changed=[row for kuri in sl for row in folders_by_kuri.get(kuri, ())],
            committed_at=final.get("committed_at") or "", size_bytes=chain_size,
            size_delta_bytes=0, signer=signer,
            # namespaced off the caller's commit so the deterministic uuid (book:commit:seq)
            # can never collide with the book's real sequence — and a crash re-drive rebuilds
            # the same yObj BODIES. Not the same kuris: `signer=signer` below means each rebuild
            # carries a fresh randomized sr25519 signature, so a re-land is k-1 new blobs, not an
            # idempotent no-op. The body stability is what keeps the split's shape from drifting.
            book=f"{book_uuid}:split:{to_root}",
            summary={"title": f"attestation batch {i}/{k} (split commit)",
                     "body": f"{len(sl)} arikuri(s) of oversized commit {commit_kuri}; the "
                             f"root holds at the base until the final batch advances it."})
        c_kuri = store.put(canonical_json(c).encode("utf-8"))
        verify(store, (c_kuri,), book_uuid=book_uuid)
        chain.update_custodian_metadata_with_arikuris(
            channel_id, from_kuri=from_root, to_kuri=from_root, commit_kuri=c_kuri,
            arikuris=sl, commit_size=chain_size, release_lock=False, signer=signer)
        prev = c_kuri
    chain.update_custodian_metadata_with_arikuris(
        channel_id, from_kuri=from_root, to_kuri=to_root, commit_kuri=commit_kuri,
        arikuris=slices[-1], commit_size=commit_size, release_lock=False, signer=signer)
    return None
