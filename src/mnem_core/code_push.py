"""THE RELEASE PUSH AS A LIBRARY — push a release tree into a code book, read it back, file its ARIKURI.

docs: mnem-cloud `docs/plans/tenant-system-codebooks-build-plan.md` §1.2, §3 row A2 (fix (o)). The provisioner
must put three products into a tenant's freshly created, EMPTY code books at CODEBOOKS_READY, with the
custodian key held IN PROCESS (a Keypair read at a hidden prompt — never argv, never env):

    mnem-archivist   a git checkout at a sha          licence policy `proprietary`
    mnem-cloud       a git checkout at a sha          licence policy `proprietary`
    mnem-chain       an ASSEMBLED directory (the Metarium tree + GENESIS.md + chainspecs), NOT a git
                     checkout                         licence policy `upstream`

`ops/release-code.py push` does the same job for an operator at a shell, but through env
(`MNEM_OPERATOR_MNEMONIC`, `MNEM_RPC`), the operator vault, a `git worktree add`, and a subprocess into
`ops/push-book-release.sh` → `ops/kilai.py`. None of that is usable from a provisioner holding a key in a
variable. :func:`push_tree` is the same release, driven through `content.kilai.KilaiLocal` in process, with
every collaborator INJECTED: the signer object, a factory for the kilai stacks, and the chain client that
files the arikuri.

THE TREE. The same bytes the CLI would ship: every regular file of `tree_dir` (`git ls-files` when
`tree_dir/.git` exists, exactly as kilai `import-dir` decides; a filesystem walk otherwise, `.git` skipped),
minus the undistributable skills (`code_release.EXCLUDED_DIRS`), minus any `VERSION.json`/`MANIFEST.json`
the tree carries (never taken from the tree), plus the two the release writes (`code_release.version_bytes`
of the VERSION.json `version_json_for` builds from the pin's fields, and `code_release.build_manifest`).
The caller's directory is never modified.

THE HAZARDS `ops/push-book-release.sh` guards, carried over as code (numbers are the script's):
  1+2. a SHALLOW clone/push never moves the branch ref           → the clone is always FULL; a work dir
                                                                    holding a shallow clone is refused
  4.   a /tmp reaper deletes a clone mid-job                     → a work dir under tmp is refused
  5.   the CAS base must be the REAL on-chain root               → the push clone is made fresh, right
                                                                    before the commit; `KilaiLocal.push`
                                                                    re-reads the live root and pins to it
  -    a reused clone is pinned to the book it was cloned from   → a work dir holding a clone of another
                                                                    book/channel is refused, never reused
  -    a push receipt is not proof                               → the root must have MOVED, and a FRESH
                                                                    full clone must read back equal, file by
                                                                    file, before any arikuri is filed
  -    an empty tree deletes the book's worktree                 → an empty tree is refused
  -    a crash mid-clone leaves a half-made dir                  → an ownership marker is written first;
                                                                    a matching half-made clone is cleared
  -    kilai skips symlinks / reads the working tree             → any symlink is REFUSED (git or not); a
                                                                    git tree must be clean and at git_sha
  3.   "kilai runs whatever tree it is invoked from"             → not applicable in process: the code that
                                                                    pushes is the code the caller imported
IDEMPOTENT: when the book's `main` already reads back as exactly this tree, nothing is committed; when the
arikuri is already in chain state, nothing is filed. A second call returns the same result.

SECRETS: the signer is passed as an object and handed to kilai and the chain client. It is never written to
`os.environ`, argv, a file, or a log line; nothing here prints at all.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional

from . import code_release as cr

#: The products `push_tree` releases and the licence policy of each — `code_release.CODEBOOK_PRODUCTS`, NOT
#: `code_release.PRODUCTS` (the operator-facing install/update set: `release-code.py --product`, `mnem-update`,
#: get.mnem.com). mnem-cloud and mnem-chain live in a tenant's code books; neither is operator-installable.
RELEASE_PRODUCTS: Mapping[str, str] = cr.CODEBOOK_PRODUCTS
LICENSE_POLICIES = ("proprietary", "upstream")

#: The branch a release lands on — the one a deploy builds from and `release-code.py` reads back.
BRANCH = "main"

#: A work dir under any of these is refused (hazard 4). Checked on the path as given AND as resolved.
REFUSED_WORK_PREFIXES = ("/tmp/", "/private/tmp/", "/var/tmp/")

#: Sub-directories of `work_dir`: the push clone and the read-back clone are separate, and the read-back
#: one is ALWAYS fresh — a push clone's local `main` can be ahead of the chain (kilai saves the commit before
#: it anchors), so reading it back there would certify a release that never landed.
PUSH_SUBDIR = "push"
READBACK_SUBDIR = "readback"

#: An upstream licence file at the top of the tree: LICENSE, LICENCE, COPYING, and their suffixed forms
#: (`LICENSE-APACHE2`, `LICENSE-GPL3`, `LICENSE.md`, `COPYING.txt`).
_UPSTREAM_LICENSE_RE = re.compile(r"^(?:licen[cs]e|copying)(?:[._-][A-Za-z0-9._-]*)?$", re.IGNORECASE)

#: The factory a caller injects: `open_stacks(dep_dir) -> (origin_stack, local_stack, key)` — the ORIGIN
#: deployment stack for the code book, a LOCAL throwaway stack rooted under `dep_dir`, and the book's
#: content key. `bootstrap.kilai.build_stacks(dep_dir, book, channel, signer=kp)[:3]` is the env-driven
#: one; a provisioner builds its own from what it already holds.
OpenStacks = Callable[[str], tuple]


# ---- the tree ------------------------------------------------------------------------------------------------

def license_policy_for(product: str) -> str:
    try:
        return RELEASE_PRODUCTS[product]
    except KeyError:
        raise cr.ReleaseError(f"unknown product {product!r} (push_tree releases one of "
                              f"{tuple(RELEASE_PRODUCTS)})") from None


def _mode_of(st_mode: int) -> int:
    return 0o755 if st_mode & 0o111 else 0o644


def _git(tree_dir: str, *args) -> str:
    out = subprocess.run(["git", "-C", tree_dir, *args], capture_output=True, check=False)
    if out.returncode != 0:
        raise cr.ReleaseError(f"{tree_dir} has a .git but `git {args[0]}` failed: "
                              f"{out.stderr.decode('utf-8', 'replace').strip()[-300:]}")
    return out.stdout.decode("utf-8", "surrogateescape")


def _refuse_symlinks(tree_dir: str, links: list) -> None:
    if links:
        shown = ", ".join(links[:5]) + (f", … (+{len(links) - 5} more)" if len(links) > 5 else "")
        raise cr.ReleaseError(
            f"the release tree {tree_dir} holds {len(links)} symlink(s): {shown}. A code book stores bytes, "
            f"not links, so a symlink would silently vanish from the release (and a build that needs it would "
            f"break while the arikuri still vouched for the tree). Replace them with a manifest the build "
            f"re-creates (e.g. SYMLINKS.txt + restore-symlinks.sh) before pushing; push_tree never skips one.")


def _git_tracked(tree_dir: str, git_sha: Optional[str]) -> list:
    """`(path, mode)` for every tracked file of a git checkout that is EXACTLY `git_sha`, clean.

    Refused, in this order: a tracked symlink (mode 120000) or submodule (160000) — never skipped; a tracked
    path that is not a regular file ON DISK (`lstat`: a file replaced by a symlink, possibly pointing out of
    the tree, must never be read through); HEAD that is not `git_sha` (VERSION.json names the commit, so it
    must BE the commit); and any change `git status --porcelain` reports, untracked files included (the
    working tree is what is read, so it must equal HEAD)."""
    entries, links, odd = [], [], []
    for rec in _git(tree_dir, "ls-files", "-s", "-z").split("\x00"):
        if not rec:
            continue
        meta, path = rec.split("\t", 1)
        mode = meta.split()[0]
        if mode == "120000":
            links.append(path)
            continue
        if mode == "160000":
            odd.append(f"{path} (submodule)")
            continue
        entries.append((path, cr.git_mode(mode)))
    _refuse_symlinks(tree_dir, links)
    for path, _mode in entries:
        try:
            st = os.lstat(os.path.join(tree_dir, path))
        except FileNotFoundError:
            odd.append(f"{path} (missing)")
            continue
        if not stat.S_ISREG(st.st_mode):
            odd.append(f"{path} ({'symlink' if stat.S_ISLNK(st.st_mode) else 'not a file'})")
    if odd:
        raise cr.ReleaseError(f"{len(odd)} tracked path(s) in {tree_dir} are not a regular file on disk: "
                              f"{', '.join(odd[:5])}. Only regular files ship; refusing.")
    head = _git(tree_dir, "rev-parse", "HEAD").strip()
    if head != git_sha:
        raise cr.ReleaseError(f"the git checkout {tree_dir} is at HEAD {head}, but the release names git_sha "
                              f"{git_sha}. VERSION.json must name the commit actually shipped.")
    dirty = [line for line in _git(tree_dir, "status", "--porcelain", "--untracked-files=all").splitlines()
             if line.strip()]
    if dirty:
        raise cr.ReleaseError(f"the git checkout {tree_dir} is not clean ({len(dirty)} change(s), e.g. "
                              f"{dirty[0].strip()!r}); the working tree must be exactly {git_sha[:9]}.")
    return entries


def _walked(tree_dir: str) -> list:
    """`(path, mode)` for every regular file under `tree_dir`, `.git` skipped. A symlink (to a file or a
    directory) or any other non-regular entry is REFUSED, never skipped."""
    entries, links, odd = [], [], []
    for dirpath, dirnames, filenames in os.walk(tree_dir, followlinks=False):
        rel = lambda name: os.path.relpath(os.path.join(dirpath, name), tree_dir).replace(os.sep, "/")  # noqa: E731
        keep = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            if os.path.islink(os.path.join(dirpath, d)):
                links.append(rel(d))
            else:
                keep.append(d)
        dirnames[:] = keep
        for fn in sorted(filenames):
            st = os.lstat(os.path.join(dirpath, fn))
            if stat.S_ISLNK(st.st_mode):
                links.append(rel(fn))
            elif not stat.S_ISREG(st.st_mode):
                odd.append(rel(fn))
            else:
                entries.append((rel(fn), _mode_of(st.st_mode)))
    _refuse_symlinks(tree_dir, sorted(links))
    if odd:
        raise cr.ReleaseError(f"{len(odd)} entr(ies) in {tree_dir} are not regular files: {', '.join(odd[:5])}")
    return entries


def read_tree(tree_dir: str, *, git_sha: Optional[str] = None) -> list:
    """`[(path, mode, data)]` for the SOURCE files of `tree_dir` — what kilai `import-dir` would file,
    minus the undistributable skills and any `VERSION.json`/`MANIFEST.json` (the release writes those).
    A git checkout (`tree_dir/.git` exists) must be clean and at `git_sha`; no tree may hold a symlink."""
    if not os.path.isdir(tree_dir):
        raise cr.ReleaseError(f"the release tree {tree_dir!r} is not a directory")
    if os.path.exists(os.path.join(tree_dir, ".git")):
        entries = _git_tracked(tree_dir, git_sha)
    else:
        entries = _walked(tree_dir)
    files = []
    for path, mode in entries:
        cr.check_rel_path(path)
        if cr.is_excluded(path) or path in (cr.VERSION_NAME, cr.MANIFEST_NAME):
            continue
        full = os.path.join(tree_dir, path)
        fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))   # a symlink swapped in now fails
        with os.fdopen(fd, "rb") as f:
            data = f.read()
        files.append((path, mode, data))
    if not files:
        raise cr.ReleaseError(f"the release tree {tree_dir} is EMPTY; committing it would delete the book's "
                              f"whole worktree")
    return files


def check_license_policy(files: list, *, product: str, policy: str) -> None:
    """Refuse a tree the product's licence policy does not admit (see `RELEASE_PRODUCTS`)."""
    top = {p: data for p, _, data in files if "/" not in p}
    if policy == "proprietary":
        if cr.LICENSE_NAME not in top:
            raise cr.ReleaseError(
                f"{product}: the tree has no top-level LICENSE, and {product} is released under the "
                f"`proprietary` policy — its code is private and the licence travels with it. Add a LICENSE "
                f"reserving all rights (holder named) to the product's repository; push_tree never invents one.")
        cr.check_license(top[cr.LICENSE_NAME].decode("utf-8", "replace"))
        return
    if policy == "upstream":
        if not any(_UPSTREAM_LICENSE_RE.fullmatch(p) for p in top):
            raise cr.ReleaseError(
                f"{product}: the tree has no top-level LICENSE/LICENCE/COPYING file, and {product} is "
                f"upstream open-source code released under the `upstream` policy — its licence must ship "
                f"with it.")
        return
    raise cr.ReleaseError(f"unknown licence policy {policy!r} (one of {LICENSE_POLICIES})")


def version_json_for(*, product: str, version: str, git_sha: str, data_schema: int,
                     released_at: Optional[str] = None, notes=(), requires: Optional[Mapping] = None) -> dict:
    """The `VERSION.json` body for a code-book release — `code_release.build_version` over the code-book
    product set. For a dated version `released_at` defaults to MIDNIGHT UTC OF THE VERSION'S DATE, so it is a function of the
    version alone: a re-run on another day writes the same bytes, and the idempotent re-push stays a no-op
    (a wall-clock default would re-mint VERSION.json and re-push every time)."""
    if released_at is None:
        day = cr.version_date(version)
        if day is None:
            raise cr.ReleaseError(f"{version} is M.N.P, which names no date: pass released_at (the ledger freezes it, "
                                  f"so a re-push writes the same bytes)")
        released_at = f"{day.isoformat()}T00:00:00Z"
    return cr.build_version(product=product, version=version, git_sha=git_sha, released_at=released_at,
                            data_schema=data_schema, notes=notes, requires=requires, products=RELEASE_PRODUCTS)


def _check_version_json(version_json: Mapping, product: str) -> str:
    """A caller-built VERSION.json must be exactly what `build_version` makes of its own fields."""
    if not isinstance(version_json, Mapping):
        raise cr.ReleaseError("version_json must be a mapping (the VERSION.json body)")
    if version_json.get("product") != product:
        raise cr.ReleaseError(f"version_json names product {version_json.get('product')!r}, not {product!r}")
    fields = ("version", "git_sha", "released_at", "data_schema", "notes")
    missing = [f for f in fields if f not in version_json]
    if missing:
        raise cr.ReleaseError(f"version_json is missing {missing}")
    rebuilt = cr.build_version(product=product, requires=version_json.get("requires"), products=RELEASE_PRODUCTS,
                               **{f: version_json[f] for f in fields})
    if rebuilt != dict(version_json):
        raise cr.ReleaseError("version_json is not a canonical VERSION.json (build_version disagrees with it)")
    return rebuilt["version"]


def release_files(tree_dir: str, *, product: str, version_json: Mapping,
                  license_policy: Optional[str] = None) -> list:
    """The release tree as `[(path, mode, data)]`, `VERSION.json` and `MANIFEST.json` included — the same
    two files, byte for byte, that `ops/release-code.py prepare_tree` writes for the same source + version."""
    policy = license_policy_for(product)
    if license_policy is not None and license_policy != policy:
        raise cr.ReleaseError(f"{product} is released under the {policy!r} licence policy, not "
                              f"{license_policy!r} (the table is RELEASE_PRODUCTS)")
    version = _check_version_json(version_json, product)
    files = read_tree(tree_dir, git_sha=version_json["git_sha"])
    check_license_policy(files, product=product, policy=policy)
    files.append((cr.VERSION_NAME, 0o644, cr.version_bytes(version_json)))
    manifest = cr.build_manifest(product=product, version=version, files=files,
                                 products=RELEASE_PRODUCTS, require_license=False)
    files.append((cr.MANIFEST_NAME, 0o644, cr.manifest_bytes(manifest)))
    return sorted(files, key=lambda f: f[0])


# ---- the work dir and its clones -------------------------------------------------------------------------------

def check_work_dir(work_dir: str) -> str:
    """The absolute work dir, or a refusal when it is under a reaped tmp (hazard 4)."""
    if not work_dir:
        raise cr.ReleaseError("push_tree needs a work_dir (a durable directory it owns)")
    absolute = os.path.abspath(os.path.expanduser(work_dir))
    for candidate in (absolute, os.path.realpath(absolute)):
        probe = candidate.rstrip("/") + "/"
        if any(probe.startswith(p) for p in REFUSED_WORK_PREFIXES):
            raise cr.ReleaseError(
                f"the work dir {work_dir} is under tmp ({candidate}). A reaper deletes by age WHILE THE JOB "
                f"RUNS, and the failure presents as book corruption (ContentError: unknown kuri) when it is "
                f"really the clone's own cache vanishing. Use a durable path, e.g. under the home directory.")
    return absolute


#: Written into a clone dir BEFORE anything else goes there, so a clone that dies half-way (a dropped
#: tunnel mid-transfer) leaves a directory push_tree can still recognise as its own and clear on the re-run.
OWNER_FILE = ".push_tree-owner.json"


def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        if not isinstance(doc, dict):
            raise ValueError
        return doc
    except (OSError, ValueError):
        raise cr.ReleaseError(f"cannot read {path}: the clone directory is damaged; remove it, or use another "
                              f"work_dir") from None


def guard_clone_dir(clone_dir: str, *, book_uuid: str, channel: int) -> None:
    """Refuse a directory already holding a clone of ANOTHER book/channel, or a SHALLOW one; then clear it.

    A reused clone follows its own `kilai.json`, not the coordinates it is handed - so pushing through a
    stale one would anchor this tree onto the wrong book, and the root-moved proof would still pass. The
    work dir is the caller's, one per code book; a mismatch means the caller is confused, so nothing is
    deleted. Ownership is read from the marker written BEFORE the clone (:data:`OWNER_FILE`) and from
    `kilai.json`; a half-made clone (marker, no `kilai.json`) of THIS book is cleared, so a crash mid-clone
    never wedges the work dir. A non-empty directory carrying neither is not push_tree's, and is refused.
    A matching clone is removed: every push and every read-back starts from a fresh full clone."""
    if not os.path.lexists(clone_dir):
        return
    if os.path.islink(clone_dir) or not os.path.isdir(clone_dir):
        raise cr.ReleaseError(f"{clone_dir} is not a directory push_tree made; refusing to touch it")
    owner_path, state_path = os.path.join(clone_dir, OWNER_FILE), os.path.join(clone_dir, "kilai.json")
    claims = []
    if os.path.exists(owner_path):
        owner = _read_json(owner_path)
        claims.append((owner.get("book_uuid"), owner.get("channel_id"), False))
    if os.path.exists(state_path):
        state = _read_json(state_path)
        claims.append((state.get("book_uuid"), state.get("channel_id"), bool(state.get("shallow"))))
    if not claims and os.listdir(clone_dir):
        raise cr.ReleaseError(f"{clone_dir} exists, is not empty, and holds neither {OWNER_FILE} nor "
                              f"kilai.json; refusing to delete what push_tree did not make there. Use "
                              f"another work_dir.")
    for have_book, have_chan, shallow in claims:
        if have_book != book_uuid or str(have_chan) != str(channel):
            raise cr.ReleaseError(
                f"the clone at {clone_dir} is attached to book {have_book} (ch {have_chan}), not {book_uuid} "
                f"(ch {channel}). A reused clone follows its own kilai.json, so continuing would push this "
                f"tree onto the WRONG BOOK. Use a work_dir of this code book's own.")
        if shallow:
            raise cr.ReleaseError(
                f"the clone at {clone_dir} is SHALLOW. A shallow push to a source book anchors the root but "
                f"never moves the branch ref. Remove it; push_tree only ever makes full clones.")
    shutil.rmtree(clone_dir)


def _clone(open_stacks: OpenStacks, dep_dir: str, *, book_uuid: str, channel: int, signer: Any):
    """A FRESH, FULL clone of the code book into `dep_dir`. The ownership marker goes in FIRST (before any
    stack or clone touches the directory), `kilai.json` after the clone lands."""
    from .kilai import KilaiLocal  # noqa: PLC0415 - the crypto-heavy half, loaded only to push
    from .kilai_types import state_of  # noqa: PLC0415

    os.makedirs(dep_dir, exist_ok=True)
    with open(os.path.join(dep_dir, OWNER_FILE), "w", encoding="utf-8") as f:
        json.dump({"book_uuid": book_uuid, "channel_id": int(channel)}, f)
    origin_stack, local_stack, key = open_stacks(dep_dir)[:3]
    kl = KilaiLocal.clone(origin_book_uuid=book_uuid, origin_channel_id=int(channel), origin_stack=origin_stack,
                          local_stack=local_stack, key=key, signer=signer, shallow=False,
                          project_path=os.path.join(dep_dir, "clone-project.json"))
    if kl.shallow or kl.book is None:
        raise cr.ReleaseError("the clone came back SHALLOW; a release is only ever pushed from a full clone")
    with open(os.path.join(dep_dir, "kilai.json"), "w", encoding="utf-8") as f:
        json.dump(state_of(kl), f, indent=2)
    return kl, origin_stack


def read_back(open_stacks: OpenStacks, work_dir: str, *, book_uuid: str, channel: int, signer: Any) -> tuple:
    """What the CHAIN holds for the code book: `(root or None, path -> bytes of main, origin_stack)`, from a
    FRESH full clone. An unborn book, or one with no `main`, holds no files."""
    dest = os.path.join(work_dir, READBACK_SUBDIR)
    guard_clone_dir(dest, book_uuid=book_uuid, channel=channel)
    tree_out = dest + "-tree"
    shutil.rmtree(tree_out, ignore_errors=True)
    kl, origin_stack = _clone(open_stacks, dest, book_uuid=book_uuid, channel=channel, signer=signer)
    root = kl.origin.known_root
    files: dict = {}
    if root and BRANCH in kl.branches():
        kl.checkout(BRANCH, tree_out)
        files = cr.read_dir_files(tree_out)
    shutil.rmtree(tree_out, ignore_errors=True)
    shutil.rmtree(dest, ignore_errors=True)          # a whole-book replica; the next read-back is fresh anyway
    return root, files, origin_stack


# ---- the push --------------------------------------------------------------------------------------------------

def _utc(now: Optional[Callable[[], datetime]]) -> str:
    return (now or (lambda: datetime.now(timezone.utc)))().strftime("%Y-%m-%dT%H:%M:%SZ")


def _address(signer: Any) -> str:
    return str(getattr(signer, "ss58_address", None) or signer)


def push_tree(tree_dir: str, *, product: str, version: str, git_sha: str, data_schema: int,
              codebook_uuid: str, channel: int, signer: Any, open_stacks: OpenStacks, work_dir: str,
              released_at: Optional[str] = None, notes=(), requires: Optional[Mapping] = None,
              license_policy: Optional[str] = None, chain: Any = None, message: Optional[str] = None,
              now: Optional[Callable[[], datetime]] = None) -> dict:
    """Push `tree_dir` as `product`'s release into code book `codebook_uuid` on `channel`, read it back, and
    file the release zip's kuri as an ARIKURI on that channel. Idempotent end to end.

    `version`, `git_sha`, `data_schema`, `released_at`, `notes`, `requires`
                    the VERSION.json fields (:func:`version_json_for`; for a dated version `released_at`
                    defaults to its own date so the bytes are stable across re-runs; an M.N.P must pass it).
                    `git_sha` is the commit the tree was
                    built from — for mnem-chain, the Metarium commit of the release pin
    `signer`        the actant of the code channel (the custodian's in-process Keypair) — passed to kilai's
                    commit/push and to `chain.add_arikuri`, never to the environment
    `open_stacks`   `dep_dir -> (origin_stack, local_stack, key)`, see :data:`OpenStacks`
    `work_dir`      a DURABLE directory owned by this code book's pushes (not under tmp)
    `chain`         the client that files and reads the arikuri (`add_arikuri`/`has_arikuri`, a
                    `mnembook.client.MnembookClient`); default: the origin stack's own `mnembook`. The
                    keyless relay client cannot file one — pass a node-RPC client then
    `license_policy` optional; when given it must equal the product's row in :data:`RELEASE_PRODUCTS`

    Returns `{product, version, git_sha, data_schema, codebook: {uuid, channel}, files, release_kuri, root, readback,
    arikuri, pushed, commit_kuri, license_policy}`: `root` is the code channel's root after the push,
    `readback` is "clean" (anything else raises), `arikuri` is "filed" or "existing", and `pushed` says
    whether this call committed (False when the book already held exactly this tree).

    THE BRANCH IS REPLACED WHOLESALE: after a push, `main`'s worktree holds exactly the release tree. Files
    an earlier release had and this one does not are removed in the same commit (other branches are not
    touched). `ops/release-code.py push` does NOT prune - on a book holding a larger earlier release it
    refuses at the read-back instead.

    THE TREE must hold no symlink (git or not: refused, never skipped); a git checkout must be clean and at
    `git_sha`, and every tracked path a regular file on disk.

    Raises `code_release.ReleaseError` on every refusal; nothing has been filed on chain when it does,
    except a landed push whose read-back then differed (a re-run pushes again)."""
    if not isinstance(codebook_uuid, str) or not codebook_uuid.strip():
        raise cr.ReleaseError(f"codebook_uuid must be a non-empty string, got {codebook_uuid!r}")
    if isinstance(channel, bool) or not isinstance(channel, int) or channel < 0:
        raise cr.ReleaseError(f"channel must be a non-negative int, got {channel!r}")
    book_uuid = codebook_uuid
    work = check_work_dir(work_dir)
    tree_real, work_real = os.path.realpath(tree_dir), os.path.realpath(work)
    if os.path.commonpath([tree_real, work_real]) in (tree_real, work_real):
        raise cr.ReleaseError(f"the work dir {work_dir} and the release tree {tree_dir} nest inside one "
                              f"another; a later walk would ship the clones (or a clone would hold the tree). "
                              f"Keep them apart.")
    version_json = version_json_for(product=product, version=version, git_sha=git_sha, data_schema=data_schema,
                                    released_at=released_at, notes=notes, requires=requires)
    files = release_files(tree_dir, product=product, version_json=version_json, license_policy=license_policy)
    tree = {p: data for p, _, data in files}
    kuri = cr.release_kuri(cr.build_zip(files))          # deterministic: the zip `publish` would upload
    os.makedirs(work, exist_ok=True)
    push_dir = os.path.join(work, PUSH_SUBDIR)
    guard_clone_dir(push_dir, book_uuid=book_uuid, channel=channel)

    root, held, origin_stack = read_back(open_stacks, work, book_uuid=book_uuid, channel=channel, signer=signer)
    pushed, commit_kuri = False, None
    if cr.diff_trees(tree, held):
        root_before = root
        kl, origin_stack = _clone(open_stacks, push_dir, book_uuid=book_uuid, channel=channel, signer=signer)
        from .kilai_types import worktree_prefix  # noqa: PLC0415
        prefix = worktree_prefix(BRANCH)
        # A book holding an EARLIER release keeps any file this one dropped unless it is removed: the
        # import adds and overwrites, it does not prune. Removed in the same commit, before it is made.
        stale = sorted(p for p in kl.book.leaf_map() if p.startswith(prefix) and p[len(prefix):] not in tree)
        kl.file_many(BRANCH, [{"path": p, "data": tree[p]} for p in sorted(tree)])
        if stale:
            kl.book.apply_leaves(remove=stale)
        when = _utc(now)
        author = {"address": _address(signer), "authored_at": when}
        msg = message or f"{product} {version} ({git_sha[:9]})"
        kl.commit(BRANCH, msg, author=author, committed_at=when)
        res = kl.push(BRANCH, signer=signer, author=author, committed_at=when, on_conflict="report")
        if res.kind not in ("fast_forward", "merged"):
            raise cr.ReleaseError(f"the push to {book_uuid} (ch {channel}) did not land: {res.kind} "
                                  f"({len(res.conflicts)} conflict(s)); nothing was filed. Re-run once the "
                                  f"channel is free.")
        root_after = origin_stack.mnembook.channel_custodian_metadata(channel)
        if not root_after or root_after == root_before:
            raise cr.ReleaseError("the root DID NOT MOVE: the push reported success and changed nothing — the "
                                  "shallow-push signature. Nothing was filed; investigate before deploying.")
        with open(os.path.join(push_dir, "kilai.json"), "w", encoding="utf-8") as f:
            from .kilai_types import state_of  # noqa: PLC0415
            json.dump(state_of(kl), f, indent=2)
        pushed, commit_kuri = True, res.commit_kuri
        # THE PROOF: a fresh full clone, never the push clone (its `main` may be ahead of the chain).
        root, held, origin_stack = read_back(open_stacks, work, book_uuid=book_uuid, channel=channel,
                                             signer=signer)

    diff = cr.diff_trees(tree, held)
    if diff:
        shown = "; ".join(diff[:20])
        raise cr.ReleaseError(f"READ-BACK DIFFERS on book {book_uuid} (ch {channel}): {len(diff)} path(s) "
                              f"[{shown}]. The book is not the release; no arikuri was filed. A re-run pushes "
                              f"again.")

    # THE CHAIN'S AUTHORIZATION OF THESE BYTES — filed once, only after a clean read-back, and read back
    # from chain state (a receipt is not proof).
    chain = chain if chain is not None else origin_stack.mnembook
    if not (hasattr(chain, "add_arikuri") and hasattr(chain, "has_arikuri")):
        raise cr.ReleaseError("the chain client cannot file an arikuri (the keyless relay client has no "
                              "add_arikuri); pass `chain=` a node-RPC MnembookClient")
    if chain.has_arikuri(kuri, channel):
        arikuri = "existing"
    else:
        chain.add_arikuri(kuri, channel, signer=signer, idempotent=True)
        if not chain.has_arikuri(kuri, channel):
            raise cr.ReleaseError(f"the arikuri {kuri} is not in chain state on channel {channel} after "
                                  f"filing")
        arikuri = "filed"
    return {"product": product, "version": version, "git_sha": git_sha, "data_schema": data_schema,
            "codebook": {"uuid": book_uuid, "channel": channel}, "files": len(files),
            "release_kuri": kuri, "root": root, "readback": "clean", "arikuri": arikuri,
            "pushed": pushed, "commit_kuri": commit_kuri, "license_policy": license_policy_for(product)}
