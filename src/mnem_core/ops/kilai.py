#!/usr/bin/env python3
"""kilai CLI — the LOCAL, THROWAWAY worktree over an origin book (slice A of the treebook design).

Clone an origin book into a local deployment dir, buffer commits on the fork (off chain), and push
back — fast-forward or reconcile-by-merge, the anchor's CAS base always pinned (never a clobber). Nothing local
is authoritative: delete the dir and re-clone.

  ops/kilai.py clone  --origin-book B --origin-channel N --as ~/wt-myfork
  ops/kilai.py import-dir --as ~/wt-myfork --branch main --from ./deploy   # whole tree, ONE cascade
  ops/kilai.py checkout   --as ~/wt-myfork --refish main --to ./src        # whole tree, back to disk
  ops/kilai.py file   --as ~/wt-myfork --branch main --path docs/note.md --data-file ./note.md
  ops/kilai.py rm     --as ~/wt-myfork --branch main --path docs/old.md    # git rm (local only)
  ops/kilai.py commit --as ~/wt-myfork --branch main -m "edit the note" \\
                      [--link intent:achieves blake3://… --link rel:references blake3://…]
  ops/kilai.py push   --as ~/wt-myfork --branch main [--on-conflict defer|report|raise]
  ops/kilai.py fetch|branches|log|status|diff|read --as ~/wt-myfork …
  ops/kilai.py serve  --as ~/wt-myfork          # the local read surface (ops/kilai-serve.sh)

Env for the ORIGIN deployment (mirrors ops/timeline.py): MNEM_RPC, MNEM_OPERATOR_MNEMONIC,
MNEM_STORE_DIR + MNEM_INDEX_DB (or MNEM_CLOUD_STORE_REF), and the book key via MNEM_KEYRING_PATH or
MNEM_CONTENT_KEY_HEX. The local worktree lives entirely under `--as <dir>` (store/, index.db,
kilai.json — the origin identity + fork base, so fetch/push re-attach across invocations).

REMOTE-ACTANT mode (a joiner with no node, pushing a CLOUD book from a laptop): set MNEM_CLOUD_STORE_REF
to the media GATEWAY (`https://media…`, not `gs://`) + MNEM_INDEX_URL to the index. The origin store then
reads/writes blobs over the gateway's serve+accept routes, each object authorized by the index's R3
`/authorize-request` (the same door `collect-keys` uses; the byte push gates on a listener cap, the anchor
+ projection on the actant set). No filesystem, no bucket creds — just your chain key + the book key. See
content.gateway_backend.

NODE-LESS ANCHOR (any operator who cannot reach a node — including one who holds bucket credentials but
whose chain RPC is VPC-internal): set MNEM_RELAY_URL to the keyless chain-relay (+ MNEM_RELAY_TOKEN if the
relay requires a bearer). The ANCHOR then goes through the relay's PREPARE path (the relay composes +
reserves the nonce, you sr25519-sign the returned payload LOCALLY, the relay submits) instead of dialing
MNEM_RPC, which is then not needed.

THIS IS INDEPENDENT OF THE CONTENT STORE — local dir, gs:// bucket, or the media gateway all work. It
used to require a gateway store, which forced an actant holding a prefix-scoped SA onto the per-blob
gateway path for content it could move in one parallel transfer. How bytes move is a credentials
question; how the root is anchored is a reachability question.

PRECEDENCE: when BOTH are set the relay WINS and MNEM_RPC is not dialled at all — so an environment that
exports both (a tenant env file, say) anchors over the relay, which is usually what you want but is worth
knowing before you debug why the node saw nothing. Unset MNEM_RELAY_URL to force the node path.

When MNEM_RELAY_URL is unset the anchor dials the node RPC as before (unchanged). See
mnembook.relay_client.RelayMnembook.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from typing import Optional

# The LIVE wiring this CLI runs on lives in `bootstrap.kilai` — an INSTALLED package, so the custodian
# custodian's `fork_codebook` driver can import the same seam from a service image. It used to live here, in
# a script dir with no `__init__.py` that is never staged, and the custodian tooling's reach across that packaging
# boundary failed in production with `No module named 'ops'`. Imported back under the historical names so
# every call site below (and every sibling ops/ script that does `kilai._build_stacks`) is unchanged.
from mnem_core.kilai_stacks import (STATE_FILE, _post_json, _write_state, build_stacks,  # noqa: E402,F401
                             is_shallow, load_state, make_rpc_resilient, save_state, save_worktree,
                             shallow_factory, worktree_state_path)
from mnem_core.kilai_types import check_commit_graph, commit_link  # noqa: E402

#: Back-compat aliases for this CLI and the ops/ scripts that import them off `kilai` (migrate-flat-records,
#: migrate-book-registrations, file-request-kilai, refile-whoami). `build_stacks` is the public name now:
#: two packages depend on it, and a private name reaching across a package boundary is what rotted.
_build_stacks = build_stacks
_shallow_factory = shallow_factory
_make_rpc_resilient = make_rpc_resilient
_is_shallow = is_shallow


def collect_dir_items(from_dir: str) -> list:
    """Every REGULAR file under `from_dir`, as `{"path": <relative>, "data": <bytes>}` items — the
    input to the one-cascade bulk import (`KilaiLocal.file_many`). Prefers `git ls-files` (honours
    .gitignore, lists tracked paths) when `from_dir` is a git repo, else walks the tree. Filters to
    REGULAR files: a submodule gitlink (mode 160000) is listed by `git ls-files` but is a DIRECTORY on
    disk, and a symlink is not bytes to seal — both are skipped (the `is_file()`/`not is_symlink()`
    rule: either would otherwise crash the seal or corrupt the tree)."""
    import pathlib
    import subprocess

    base = pathlib.Path(from_dir)
    if not base.is_dir():
        raise SystemExit(f"--from {from_dir!r} is not a directory")
    rels = None
    if (base / ".git").exists():
        try:
            out = subprocess.run(["git", "-C", str(base), "ls-files"],
                                 capture_output=True, text=True, check=True).stdout
            rels = [p for p in out.split("\n") if p]
        except Exception:  # noqa: BLE001 — not a usable git repo → fall back to a filesystem walk
            rels = None
    if rels is None:
        rels = sorted(str(p.relative_to(base)) for p in base.rglob("*"))
    items, skipped = [], 0
    for rel in rels:
        fp = base / rel
        if fp.is_symlink() or not fp.is_file():          # symlink / submodule gitlink / dir → not a leaf
            skipped += 1
            continue
        items.append({"path": rel, "data": fp.read_bytes()})
    if skipped:
        print(f"  ({skipped} submodule/symlink/non-file entries skipped)", file=sys.stderr)
    return items


def _pending_log_path(dep_dir: str) -> str:
    return os.path.join(dep_dir, "pending-log.json")


def save_pending_log(dep_dir: str, log) -> None:  # pragma: no cover — live wiring
    """Persist a shallow worktree's buffered ActionLog between CLI invocations (the staged blobs are
    already durable in origin; only the intent needs to survive to `push`)."""
    with open(_pending_log_path(dep_dir), "w", encoding="utf-8") as f:
        f.write(log.to_json())


def load_pending_log(dep_dir: str):  # pragma: no cover — live wiring
    from mnem_core.action_log import ActionLog
    try:
        with open(_pending_log_path(dep_dir), encoding="utf-8") as f:
            return ActionLog.from_json(f.read())
    except FileNotFoundError:
        return ActionLog()


def _pending_message_path(dep_dir: str) -> str:
    return os.path.join(dep_dir, "pending-message.txt")


def save_pending_message(dep_dir: str, message: str) -> None:  # pragma: no cover — live wiring
    """Buffer a shallow worktree's commit message between CLI invocations, beside its buffered ActionLog.

    Its own file rather than a field in the log: the log is `ActionLog` JSON, a content-layer type shared
    with the anchor, and a CLI convenience does not belong in it."""
    with open(_pending_message_path(dep_dir), "w", encoding="utf-8") as f:
        f.write(message)


def load_pending_message(dep_dir: str) -> Optional[str]:  # pragma: no cover — live wiring
    try:
        with open(_pending_message_path(dep_dir), encoding="utf-8") as f:
            return f.read() or None
    except FileNotFoundError:
        return None


def clear_pending_message(dep_dir: str) -> None:  # pragma: no cover — live wiring
    """Drop the buffered message once it has LANDED — so the next push cannot silently reuse the last
    push's note, which would attribute one change's reasoning to another."""
    try:
        os.remove(_pending_message_path(dep_dir))
    except FileNotFoundError:
        pass


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kilai", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def _wt(sp):
        sp.add_argument("--as", dest="dep_dir", required=True,
                        help="the local worktree deployment dir (throwaway)")
        return sp

    c = _wt(sub.add_parser("clone", help="replicate an origin book into a local worktree"))
    c.add_argument("--origin-book", required=True)
    c.add_argument("--origin-channel", required=True, type=int)
    c.add_argument("--shallow", action="store_true",
                   help="O(1) clone: copy nothing, append one leaf without pulling the book (no branches/"
                        "merge — file/rm/push operate directly on main via the O(depth) delta anchor)")

    _wt(sub.add_parser("fetch", help="pull origin's live closure into the local store (no ref moves)"))
    _wt(sub.add_parser("branches", help="list local branches"))

    imp = _wt(sub.add_parser("import-dir",
                             help="stage an ENTIRE directory into the working copy in ONE cascade"))
    imp.add_argument("--branch", default="main")
    imp.add_argument("--from", dest="from_dir", required=True,
                     help="directory whose files to stage (paths become branch-relative)")

    f = _wt(sub.add_parser("file", help="edit ONE file in the working copy (local only)"))
    f.add_argument("--branch", default="main")
    f.add_argument("--path", required=True, help="branch-relative path")
    f.add_argument("--data-file", required=True, help="file whose bytes to seal + file")

    r = _wt(sub.add_parser("rm", help="remove a file from the working copy (local only; git rm)"))
    r.add_argument("--branch", default="main")
    r.add_argument("--path", required=True, help="branch-relative path to remove")

    m = _wt(sub.add_parser("commit", help="snapshot the branch worktree (buffered; off chain)"))
    m.add_argument("--branch", default="main")
    m.add_argument("-m", "--message", required=True)
    m.add_argument("--link", dest="links", nargs=2, action="append", default=None,
                   metavar=("PREDICATE", "TARGET"),
                   help="link the commit to a document, e.g. --link intent:achieves blake3://<plan>. "
                        "Repeatable. The predicate must be in the closed vocabulary. Stored UNENCRYPTED "
                        "with the commit: the target is readable without the book key. Not available on a "
                        "--shallow worktree, which makes no commit to carry it.")

    u = _wt(sub.add_parser("push", help="push the fork back to origin (FF or reconcile-by-merge)"))
    u.add_argument("--branch", default="main")
    u.add_argument("--on-conflict", choices=("defer", "report", "raise"), default="defer")
    u.add_argument("-m", "--message", default=None,
                   help="the commit message for a SHALLOW push (a deep push carries its commits' own "
                        "messages). Omitted, a message buffered by `commit -m` is used.")
    u.add_argument("--pr-book", default=None,
                   help="the custodian's REQUEST book uuid. When given (with --pr-channel), a push that "
                        "cannot land — conflicted, or held off the commit-lock — FILES a `pull_request` "
                        "into that book's per-book numbered queue instead of only reporting a status. "
                        "Without it the push behaves exactly as before and prints what to do by hand. "
                        "NOT available on a --shallow worktree (no commit, so no tip to propose) — "
                        "passing it there is refused rather than ignored.")
    u.add_argument("--pr-channel", default=None, type=int,
                   help="the request book's channel. BOTH halves or neither: a coordinate pair is one "
                        "fact, and filing a leaf into the wrong channel seals it with a key that "
                        "channel's readers do not hold (the ops/file-request-kilai.py rule).")

    lg = _wt(sub.add_parser("log", help="the branch's commit history (newest first)"))
    lg.add_argument("--branch", default="main")

    st = _wt(sub.add_parser("status", help="uncommitted worktree changes"))
    st.add_argument("--branch", default="main")

    d = _wt(sub.add_parser("diff", help="change set between two refs/commits"))
    d.add_argument("from_refish")
    d.add_argument("to_refish")

    r = _wt(sub.add_parser("read", help="checkout-by-path: print a ref's file to stdout"))
    r.add_argument("--refish", default="main")
    r.add_argument("--path", required=True)

    co = _wt(sub.add_parser("checkout", help="materialize a ref's WHOLE tree onto disk (the working copy)"))
    co.add_argument("--refish", default="main")
    co.add_argument("--to", dest="to_dir", required=True,
                    help="destination directory (replaced wholesale; all-or-nothing)")

    _wt(sub.add_parser("serve", help="start the local read surface (index + media over the worktree)"))

    # --- the MERGER's side: the numbered PR queue -------------------
    # The queue has had a read/advance API and a documented procedure since slice C, and no command.
    # These five are that command; `pr merge` is the only one that writes to the chain.
    pr = sub.add_parser("pr", help="review + merge the pull requests filed against a codebook")
    prs = pr.add_subparsers(dest="pr_cmd", required=True)

    def _q(sp, *, needs_pr: bool):
        # The REQUEST book holds the queue; the TARGET book is what a merge acts on. Two coordinate
        # pairs, named separately, because they are different books on different channels under
        # different keys — and conflating them is how a PR tool reads the queue with the codebook's key.
        sp.add_argument("--pr-book", required=True, help="the request book holding the queue")
        sp.add_argument("--pr-channel", required=True, type=int, help="its channel")
        if needs_pr:
            sp.add_argument("--target-book", required=True, help="the TARGET codebook")
            sp.add_argument("--target-channel", required=True, type=int, help="its channel")
            sp.add_argument("--as", dest="dep_dir", default="/tmp/kilai-pr", help=argparse.SUPPRESS)
            sp.add_argument("--number", required=True, type=int)
            sp.add_argument("--into", default="main", help="the branch a merge would land in")
        return sp

    pl = _q(prs.add_parser("list", help="the queue, number-ordered"), needs_pr=False)
    pl.add_argument("--target-book", default=None, help="only PRs against this book (default: all)")
    pl.add_argument("--status", default=None, help="only this status (e.g. pending)")

    _q(prs.add_parser("show", help="one PR + what merging it would change"), needs_pr=True)

    pc = _q(prs.add_parser("checkout", help="materialize the proposal so a reviewer can RUN its suite"),
            needs_pr=True)
    pc.add_argument("--to", dest="to_dir", required=True, help="destination (replaced wholesale)")

    pv = _q(prs.add_parser("review", help="record a verdict, PINNED to the tip that would land"),
            needs_pr=True)
    pv.add_argument("--verdict", required=True, choices=("approve", "request_changes", "comment"))
    pv.add_argument("--body", default=None, help="what you found")
    pv.add_argument("--claim", action="store_true", help="also advance the PR to in_progress")

    pm = _q(prs.add_parser("merge", help="merge an APPROVED PR — one anchored flip (plus a vessel)"),
            needs_pr=True)
    pm.add_argument("--reviewer", action="append", default=None,
                    help="an address whose approval counts (repeatable; default: your own). A "
                         "requester's approval of their own PR NEVER counts.")
    return p


def _now_iso() -> str:  # pragma: no cover — live wiring
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _open(dep_dir: str):  # pragma: no cover — live wiring
    from mnem_core.kilai import KilaiLocal
    origin = load_state(dep_dir)
    shallow = is_shallow(dep_dir)
    origin_stack, local_stack, key, signer = build_stacks(dep_dir, origin.book_uuid,
                                                           origin.channel_id, shallow=shallow)
    kl = KilaiLocal.attach(origin=origin, local_stack=local_stack, origin_stack=origin_stack, key=key,
                           shallow=shallow)
    if shallow:
        kl.pending_log = load_pending_log(dep_dir)               # restore buffered adds/deletes (blobs already durable)
    else:
        kl.book.resume()                                 # reload the fork from the local projection
    return kl, signer


def _author(signer) -> dict:  # pragma: no cover — live wiring
    return {"address": signer.ss58_address, "authored_at": _now_iso()}


def pr_coords(pr_book, pr_channel):
    """`(book, channel)` for the PR handoff, or None when the operator named neither. PURE, so the rule
    below is unit-testable (the `file-request-kilai.resolve_target` precedent).

    BOTH halves or NEITHER. There is deliberately no fallback that fills the channel from somewhere
    else: filing the leaf into a channel the request book does not live on anchors it against the wrong
    ACL and seals it with a key that channel's readers do not hold. A coordinate pair is one fact, so if
    the operator names either half they own both. Raising beats guessing here — a misfiled governance
    record is not something the operator finds out about by reading a warning."""
    if pr_book is None and pr_channel is None:
        return None
    if pr_book is None or pr_channel is None:
        raise SystemExit("--pr-book and --pr-channel go together (a coordinate pair is one fact): "
                         "filing into the wrong channel anchors the request against the wrong ACL and "
                         "seals it with a key its readers do not hold.")
    return pr_book, pr_channel


def _pr_filer(a, signer):  # pragma: no cover — live wiring
    """The `pr_filer` for `push`, or None when the operator named no request book.

    Returns None LOUDLY rather than quietly: a push that cannot land is exactly when the operator most
    needs to know a PR was not filed, and the whole defect this closes was a handoff everyone believed
    was automatic. So the caller prints the flags to pass.

    The request book's key is its OWN, from the keyring — never the code book's. `build_stacks` resolves
    it per book (the no-default-fallback keyring raises for an unrecorded book rather than silently
    sealing with the wrong key), which is why this builds a second stack rather than reusing the push's."""
    coords = pr_coords(a.pr_book, a.pr_channel)
    if coords is None:
        return None
    from mnem_core.archiver import Archiver
    from mnem_core.ops import ops_edge
    PrincipalBook = ops_edge("principal_book")            # physical.inventory.PrincipalBook (injected)
    pull_request_filer = ops_edge("pull_request_filer")   # physical.requests.pull_request_filer (injected)

    pr_book, pr_channel = coords
    req_stack, _local, req_key, _s = build_stacks(a.dep_dir, pr_book, pr_channel)
    book = PrincipalBook(Archiver(req_stack.make_store(pr_book), req_stack.mnembook),
                         channel_id=pr_channel, book_uuid=pr_book, key=req_key,
                         repository=req_stack.repository)
    # The contributor files in its OWN name — the `stage_contribution` wall, for the same reason: a signer
    # is a capability, so a filer that let the caller name a different requester would let one principal
    # attribute a proposal to another.
    return pull_request_filer(book, requester=signer.ss58_address, signer=signer)


def _sync_projection(kl, signer, res) -> None:  # pragma: no cover — live wiring
    """After a LANDED push, propagate the main-tree projection (path→kuri at the anchored root) to the master
    index at MNEM_INDEX_URL — so a reader resolves paths against the chain-anchored root (the
    one-master-index invariant), without a separate `ops/sync-index-projection.py` run. R3 write-authed
    (actant-gated), non-secret payload. Best-effort: the anchor already landed (it's the chain truth), so a
    projection failure is WARNED with the manual fallback, never a rollback. Only runs when MNEM_INDEX_URL is
    set (the remote/gateway origin) and the push actually moved the root."""
    index_url = os.environ.get("MNEM_INDEX_URL")
    if not index_url or res.kind not in ("fast_forward", "merged"):
        return
    try:
        from mnem_core.index_sync import RemoteIndexRepository
        # `kl.projection` — the same walk the anchor-side refresh uses, at the root the push LANDED (not
        # whatever the local tree happens to hold). `dict(kl.book.walk())` was a leaf-only, graft-blind,
        # facts-less answer, and it raised on a SHALLOW worktree (`kl.book is None`) — swallowed below as a
        # warning while the master index kept lagging.
        from mnem_core.index_refresh import row_fact_kwargs
        rows = kl.projection_rows(res.origin_root, commit_kuri=getattr(res, "commit_kuri", None))
        paths = rows["upserts"]
        pusher = RemoteIndexRepository(base_url=index_url, address=signer.ss58_address,
                                       chain_sign=lambda m: signer.sign(m).hex())
        pusher.put_book(kl.origin.book_uuid, root_kuri=res.origin_root, paths=paths, ytypes=rows["ytypes"],
                        sizes=rows["sizes"], **row_fact_kwargs(pusher, rows["ancestry"], rows["commit"]))
        print(f"projection synced to master index ({len(paths)} paths @ {res.origin_root[:20]}…)",
              file=sys.stderr)
    except Exception as e:  # noqa: BLE001 — never fail a landed push on the follow-on projection
        print(f"WARNING: projection push to {index_url} failed ({e}); the ANCHOR LANDED but the master index "
              f"lags — run: ops/sync-index-projection.py push --index {index_url} --book-uuid "
              f"{kl.origin.book_uuid} --channel {kl.origin.channel_id}", file=sys.stderr)


def _request_book(a):  # pragma: no cover — live wiring
    """The request book holding the PR queue, opened over the ORIGIN deployment with its OWN key."""
    from mnem_core.archiver import Archiver
    from mnem_core.ops import ops_edge
    PrincipalBook = ops_edge("principal_book")            # physical.inventory.PrincipalBook (injected)

    # A scratch dir for the LOCAL half `build_stacks` insists on building; only the ORIGIN half is
    # used. Created here rather than assumed: `pr list` used to name a path nothing made, and died on
    # `sqlite3.OperationalError: unable to open database file` on its very first invocation.
    dep = getattr(a, "dep_dir", None) or tempfile.mkdtemp(prefix="kilai-pr-read-")
    os.makedirs(dep, exist_ok=True)
    stack, _local, key, signer = build_stacks(dep, a.pr_book, a.pr_channel)
    book = PrincipalBook(Archiver(stack.make_store(a.pr_book), stack.mnembook),
                         channel_id=a.pr_channel, book_uuid=a.pr_book, key=key,
                         repository=stack.repository)
    return book, signer


def _target_stack(a):  # pragma: no cover — live wiring
    """The ORIGIN deployment stack for the TARGET codebook, plus its key and the operator's signer.

    THE MERGER OPERATES ON THE TARGET, never on a local fork — the invariant `bootstrap.pr_surface`
    documents at length, and the one whose violation let an unreviewed commit fast-forward onto main."""
    dep = a.dep_dir or tempfile.mkdtemp(prefix="kilai-pr-target-")
    os.makedirs(dep, exist_ok=True)
    origin, _local, key, signer = build_stacks(dep, a.target_book, a.target_channel)
    return origin, key, signer


def _pr_command(a) -> int:  # pragma: no cover — argument plumbing; the DECISIONS are elsewhere
    """The merger's side of the queue. THIN BY DESIGN: every decision lives in
    `bootstrap.pr_surface`, which the tests drive directly (tests/test_pr_merge_surface.py).

    The first version held the decisions here, behind this same `no cover` pragma, and three real bugs
    hid in exactly that space — a guard reading the local fork instead of the target, a review path
    reading the local store where a bundle tip is absent, and a crash on a hardcoded scratch dir that
    nothing created. What is left is argparse and printing."""
    from mnem_core.ops import ops_edge
    pr_surface = ops_edge("pr_surface")()                 # bootstrap.pr_surface (injected)

    rb, req_signer = _request_book(a)

    if a.pr_cmd == "list":
        rows = rb.list_pull_requests(target_book=a.target_book, status=a.status)
        for r in rows:
            p = r.get("params") or {}
            revs = p.get("reviews") or []
            print(f"#{p.get('pr_number'):<4} {r.get('status'):<12} {p.get('review_state', '-'):<18} "
                  f"{r.get('target')}  {p.get('source_branch') or p.get('branch') or '-'}  "
                  f"{(p.get('to_commit_kuri') or '-')[:28]}  reviews={len(revs)}  "
                  f"by {str(r.get('requester', '?'))[:12]}")
        if not rows:
            print("(the queue is empty)", file=sys.stderr)
        return 0

    stack, key, signer = _target_stack(a)
    try:
        pr = rb.read_pull_request(a.target_book, a.number)
    except KeyError:
        # A mistyped number is an operator slip, not a stack trace. `list` is the answer they want.
        raise SystemExit(f"no pull request #{a.number} for book {a.target_book} — "
                         f"`kilai.py pr list --pr-book {a.pr_book} --pr-channel {a.pr_channel}` "
                         f"shows the queue") from None
    ch = a.target_channel

    if a.pr_cmd == "show":
        print(json.dumps({k: pr.get(k) for k in
                          ("kind", "target", "requester", "status", "created_at", "params")}, indent=2))
        try:
            rows = pr_surface.proposal_diff(stack, a.target_book, ch, pr, key=key, into=a.into)
        except (KeyError, ValueError) as e:
            print(f"\ncannot diff: {e}", file=sys.stderr)
            return 1
        print(f"\nwhat merging this into {a.into} would change:", file=sys.stderr)
        for c in rows:
            print(f"  {getattr(c, 'change', '?'):9} {getattr(c, 'path', c)}")
        return 0

    if a.pr_cmd == "checkout":
        try:
            rep = pr_surface.checkout_pull_request(stack, a.target_book, ch, pr, a.to_dir, key=key)
        except Exception as e:  # noqa: BLE001 — CheckoutError/ContentError are the LIKELY failures here
            # `(KeyError, ValueError)` was the catch, and neither `CheckoutError` nor `ContentError`
            # derives from those — so the two most probable outcomes (a leaf that will not unseal
            # because this hand lacks the key; a closure that never arrived) reached the reviewer as a
            # traceback instead of the sentence each of them carefully constructs.
            raise SystemExit(f"{type(e).__name__}: {e}") from None
        print(f"checked out PR #{a.number} -> {rep.dest} ({rep.files} files, {rep.bytes_written} bytes) "
              f"— run its suite there, then `pr review --verdict …`", file=sys.stderr)
        return 0

    if a.pr_cmd == "review":
        try:
            # `review_tip` IS the shared expression — `resolve_proposal` was called directly here, which
            # left the helper with no production caller and the claim "the single expression both use"
            # false. One name, one call site each.
            pinned = pr_surface.review_tip(stack, a.target_book, ch, pr, key=key)
        except (KeyError, ValueError) as e:
            raise SystemExit(str(e))
        rb.append_pr_review(a.target_book, a.number, reviewer=req_signer.ss58_address,
                            verdict=a.verdict, reviewed_commit_kuri=pinned, body=a.body,
                            signer=req_signer, committed_at=_now_iso(),
                            new_status="in_progress" if a.claim else None)
        print(f"recorded {a.verdict} on PR #{a.number}, pinned to {pinned[:28]}… — an approval covers "
              f"THIS tip only; a further push needs a fresh review", file=sys.stderr)
        return 0

    if a.pr_cmd == "merge":
        reviewers = pr_surface.merge_reviewers(a.reviewer, req_signer.ss58_address)
        if not reviewers:
            # BEFORE the attempt. Printing this after the merge call told the operator why it refused
            # only once it already had — the same late-guard shape the build loop keeps catching, in
            # miniature: a message that arrives after the thing it should have preceded.
            raise SystemExit("no reviewer address could be determined, so no approval can satisfy the "
                             "wall — pass --reviewer <address>")
        out = pr_surface.merge_pull_request(
            stack, rb, a.target_book, ch, a.number, key=key, signer=signer,
            author=_author(signer), committed_at=_now_iso(), into=a.into, reviewers=reviewers)

        if not out["merged"]:
            print(f"REFUSING to merge PR #{a.number}: {out['reason']}", file=sys.stderr)
            return 1
        print(f"merged PR #{a.number} into {a.into} ({out['merge_kind']}) — "
              f"{(out['merge_commit_kuri'] or '')[:28]}…", file=sys.stderr)
        if out.get("vessel_prune_error"):
            print(f"NOTE: merged, but the temporary branch {out['vessel']!r} was not pruned "
                  f"({out['vessel_prune_error']}) — harmless", file=sys.stderr)
        return 0
    return 2


def main(argv=None) -> int:  # pragma: no cover — live wiring (the class is unit-tested)
    a = build_parser().parse_args(argv)
    # `pr list` is a pure read of the request book and takes no worktree — every other command does.
    if getattr(a, "dep_dir", None):
        os.makedirs(a.dep_dir, exist_ok=True)

    if a.cmd == "clone":
        from mnem_core.kilai import KilaiLocal
        shallow = getattr(a, "shallow", False)
        origin_stack, local_stack, key, signer = build_stacks(a.dep_dir, a.origin_book,
                                                               a.origin_channel, shallow=shallow)
        kl = KilaiLocal.clone(origin_book_uuid=a.origin_book, origin_channel_id=a.origin_channel,
                              origin_stack=origin_stack, local_stack=local_stack, key=key,
                              project_path=os.path.join(a.dep_dir, "clone-project.json"),
                              signer=signer, shallow=shallow)
        save_worktree(a.dep_dir, kl)
        if shallow:
            save_pending_log(a.dep_dir, kl.pending_log)          # a fresh (empty) buffer
            # AND A FRESH MESSAGE BUFFER. Resetting the log while leaving `pending-message.txt` meant a
            # reused `--as` directory inherited the PREVIOUS session's message and attached it to an
            # unrelated delta — a wrong reason is worse than no reason, and nothing echoed the resolved
            # message anywhere, so the reuse was invisible.
            clear_pending_message(a.dep_dir)
            print(f"shallow-cloned {a.origin_book} (ch{a.origin_channel}) → {a.dep_dir} "
                  f"(copied nothing)\n  base root: {kl.origin.known_root or '(unborn)'}\n"
                  f"  append: file/rm then push (direct to main; no branches/merge)", file=sys.stderr)
            return 0
        print(f"cloned {a.origin_book} (ch{a.origin_channel}) → {a.dep_dir}", file=sys.stderr)
        print(f"  root: {kl.root_kuri}\n  branches: {', '.join(kl.branches()) or '(unborn)'}",
              file=sys.stderr)
        return 0

    if a.cmd == "serve":
        from mnem_core.ops import ops_edge
        os.execvp("bash", ["bash", ops_edge("kilai_serve_script")(), a.dep_dir])  # the archivist's ops/kilai-serve.sh

    if a.cmd == "pr":
        return _pr_command(a)

    kl, signer = _open(a.dep_dir)
    if a.cmd == "fetch":
        out = kl.fetch()
        save_worktree(a.dep_dir, kl)
        print(f"fetched: root={out.root} synced={out.synced} skipped={out.skipped}", file=sys.stderr)
        return 0
    if a.cmd == "branches":
        for b in kl.branches():
            head = kl.head(b) or {}
            print(f"{b}\t{head.get('commit_kuri', '(unborn)')}")
        return 0
    if a.cmd == "import-dir":
        items = collect_dir_items(a.from_dir)
        kuris = kl.file_many(a.branch, items)
        save_worktree(a.dep_dir, kl)          # the local root moved — refresh the freshness view
        print(f"staged {len(kuris)} files into /worktrees/{a.branch}/ in ONE cascade "
              f"→ root {kl.root_kuri}", file=sys.stderr)
        print(f"commit + push to ship: ops/kilai.py commit --as {a.dep_dir} --branch {a.branch} -m …",
              file=sys.stderr)
        return 0
    if a.cmd == "file":
        with open(a.data_file, "rb") as f:
            data = f.read()
        if kl.shallow:
            kuri = kl.stage(a.path, data, recorded_at=_now_iso())   # book-real path (no branch/worktree prefix)
            save_pending_log(a.dep_dir, kl.pending_log)
        else:
            kuri = kl.file(a.branch, a.path, data)
        save_worktree(a.dep_dir, kl)          # the local root (or the pending count) moved
        print(kuri)
        return 0
    if a.cmd == "rm":
        if kl.shallow:
            kl.stage_delete(a.path, recorded_at=_now_iso())         # pinned to the live leaf at push time
            save_pending_log(a.dep_dir, kl.pending_log)
            save_worktree(a.dep_dir, kl)
            print(a.path)
            return 0
        root = kl.unfile(a.branch, a.path)    # NotInTree if absent — a typo'd delete fails loud
        save_worktree(a.dep_dir, kl)
        print(root)
        return 0
    if a.cmd == "commit":
        try:
            graph = check_commit_graph([commit_link(p, t) for p, t in a.links or ()])
        except ValueError as e:
            raise SystemExit(f"--link refused, nothing committed: {e}") from e
        if kl.shallow and graph:
            raise SystemExit("a --shallow worktree makes no commit record, so it cannot carry --link; "
                             "clone WITHOUT --shallow. Nothing was buffered.")
        if kl.shallow:
            # A shallow worktree has no local commit to make — `file`/`rm` buffer the intent and `push`
            # lands it as ONE delta commit. But the message is still the author's to write, so buffer it
            # here rather than refusing: `commit -m … && push` now works the way it reads, and the note
            # ends up on the signed commit instead of being discarded with an exit code.
            save_pending_message(a.dep_dir, a.message)
            print(f"buffered for the next push (shallow worktree, no separate commit): {a.message!r}",
                  file=sys.stderr)
            return 0
        oid = kl.commit(a.branch, a.message, author=_author(signer), committed_at=_now_iso(), graph=graph)
        save_worktree(a.dep_dir, kl)
        print(oid)
        return 0
    if a.cmd == "push":
        if kl.shallow:
            # A SHALLOW push cannot produce a pull request, and saying so beats ignoring the flag. It
            # lands the ActionLog directly on origin's main — there is no vcs commit and no branch, so
            # `conflicts` here (a delete-vs-modify or a type collision) has no TIP for a PR to point at.
            # The flag help promises a filing, so a shallow run that silently dropped it would be the
            # same false promise this code exists to remove.
            #
            # FIRST, before the message is resolved or anything is pushed: a refusal that fires after
            # the act it refuses annotates the bad state instead of preventing it.
            if pr_coords(a.pr_book, a.pr_channel) is not None:
                raise SystemExit(
                    "a --shallow worktree cannot file a pull request: `push_shallow` lands the buffered "
                    "log directly on main and mints no commit, so a conflict has no tip to propose. "
                    "Reconcile the conflicting paths and re-push, or clone WITHOUT --shallow to get a "
                    "branch + commit a PR can name.")
            # `-m` wins over a message buffered by `commit -m`; either way the note lands on the signed
            # commit. Nothing is required — a push with no message still lands, it just says nothing.
            message = a.message or load_pending_message(a.dep_dir)
            if message:
                # ECHOED, because a buffered message is invisible otherwise: the operator who passes no
                # `-m` cannot tell which reason is about to be attached to their delta, and a stale one
                # reads as a successful push either way.
                src = "-m" if a.message else "the buffered `commit -m`"
                print(f"  message ({src}): {message.splitlines()[0][:96]}", file=sys.stderr)
            res = kl.push_shallow(signer=signer, committed_at=_now_iso(), message=message)
            save_worktree(a.dep_dir, kl)
            if res.kind == "fast_forward":
                save_pending_log(a.dep_dir, kl.pending_log)   # cleared buffer (anchor_actions_delta refreshed the
                #                                        LOCAL index O(delta) — except on a GATEWAY worktree,
                #                                        whose local index is scratch and is skipped
                #                                        (`Stack.refresh_index_on_anchor`); a remote master
                #                                        index needs a delta sync — full re-walk would defeat
                #                                        shallow)
                clear_pending_message(a.dep_dir)   # landed: never reuse it on the next push
                idx = os.environ.get("MNEM_INDEX_URL")
                if idx:
                    # The flags this prints must be the flags the tool TAKES — `sync-index-projection.py
                    # push` has --index/--book-uuid/--channel and no --from-root, and printing one it
                    # rejects turned the recommended follow-up into an argparse error.
                    print(f"NOTE: landed at {res.origin_root}. To refresh the master index at {idx} "
                          f"without pulling the book, run: ops/sync-index-projection.py push --index "
                          f"{idx} --book-uuid {kl.origin.book_uuid} --channel "
                          f"{kl.origin.channel_id}", file=sys.stderr)
            print(json.dumps({"kind": res.kind, "origin_root": res.origin_root,
                              "commit_kuri": res.commit_kuri, "attempts": res.attempts,
                              "conflicts": [str(c) for c in res.conflicts]}, indent=2))
            return 0 if res.kind in ("fast_forward", "up_to_date") else 1
        if a.message:
            print("--message applies to a SHALLOW push only: a deep push lands commits that already carry "
                  "their own messages (set them with `commit -m`).", file=sys.stderr)
            return 2
        res = kl.push(a.branch, signer=signer, author=_author(signer), committed_at=_now_iso(),
                      on_conflict=a.on_conflict, pr_filer=_pr_filer(a, signer))
        save_worktree(a.dep_dir, kl)
        _sync_projection(kl, signer, res)     # propagate path→kuri to the master index (one-master-index)
        print(json.dumps({"kind": res.kind, "origin_root": res.origin_root,
                          "commit_kuri": res.commit_kuri,   # the branch tip a filed PR points at
                          "reconciled": res.reconciled, "attempts": res.attempts,
                          "merge_state_path": res.merge_state_path,
                          "pull_request": res.pr_number, "pull_request_path": res.pr_path,
                          "conflicts": [getattr(c, "path", str(c)) for c in res.conflicts]}, indent=2))
        if res.kind in ("conflicts", "contended"):
            # The handoff, said out loud. This used to print a commit kuri and a status and leave the
            # operator to work out that a `pull_request` was owed — while the skills said the push had
            # already filed one and `ops/file-request-kilai.py` refused to file it.
            if res.pr_number is not None:
                print(f"filed pull request #{res.pr_number} at {res.pr_path} — the merger reviews the "
                      f"diff and merges (the request loop)", file=sys.stderr)
            elif res.pr_error:
                print(f"WARNING: the push did not land AND the pull request could not be filed "
                      f"({res.pr_error}). Nothing is lost — the tip is durable at origin; re-run with "
                      f"--pr-book/--pr-channel once the request book is reachable.", file=sys.stderr)
            else:
                print(f"NOTE: the push did not land ({res.kind}) and NO pull request was filed — pass "
                      f"--pr-book <custodian request book> --pr-channel <n> to hand this off as a "
                      f"governance record instead of a status.", file=sys.stderr)
        return 0 if res.kind in ("fast_forward", "merged", "up_to_date") else 1
    if a.cmd == "log":
        for kuri, doc in kl.log(a.branch):
            print(f"{kuri}  {doc.get('committed_at', '?')}  {doc.get('message', '')}")
        return 0
    if a.cmd == "status":
        for c in kl.status(a.branch):
            print(f"{c.change:9} {c.path}")
        return 0
    if a.cmd == "diff":
        for c in kl.diff(a.from_refish, a.to_refish):
            print(f"{c.change:9} {c.path}")
        return 0
    if a.cmd == "read":
        sys.stdout.buffer.write(kl.read_shallow(a.path) if kl.shallow else kl.read(a.refish, a.path))
        return 0
    if a.cmd == "checkout":
        # `read` gives you ONE file at a time, which was the whole on-disk read surface — so nothing an
        # operator (or a deploy) could run turned a code book into a directory.
        rep = kl.checkout(a.refish, a.to_dir)
        print(f"checked out {rep.files} file(s), {rep.bytes_written} bytes → {rep.dest}")
        return 0
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
