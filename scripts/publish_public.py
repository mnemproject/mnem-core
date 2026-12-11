#!/usr/bin/env python3
"""Publish one mnem-core release to the PUBLIC repo `mnemproject/mnem-core`: a snapshot commit, a tag, a wheel.

    scripts/publish_public.py --dry-run     # everything up to the push, on this machine only; nothing leaves it
    scripts/publish_public.py               # push the snapshot + tag, create the GitHub Release (the person's word)

This repository (`mnemproject/mnem-core-dev`, private) is where mnem-core is developed, with its history. The
public repo gets ONE commit per release: the tracked tree of this repo's `origin/main`, nothing else, committed as
`mnem <info@mnem.com>` with the source commit's own time, so `scripts/build_wheel.sh` at the public tag rebuilds the
published wheel bit for bit. The private history never leaves this machine.

A RUN:
  1. GUARD: the working tree is clean; HEAD is `origin/main`; pyproject's version equals `mnem_core.__version__`;
     the tag `v<version>` does not exist on the public repo yet (a published version is never replaced).
  2. AUDIT: every tracked file is checked for the deny words (tests/test_public_tree.py's list): a hit stops the
     run. Files naming an audit word are listed for the person to read.
  3. BUILD: `scripts/build_wheel.sh` builds the wheel; its sha256 and the pin line (`mnem-core.txt`) are written.
  4. SNAPSHOT: the public repo is fetched into a cache clone (`~/mnem-work/mnem-core-public`), its tree replaced by
     `git archive HEAD`, and one commit + an annotated tag `v<version>` (message: `source <sha>`) are made there.
  5. VERIFY: the wheel is rebuilt from the snapshot commit and must have the same sha256.
  6. PUBLISH (not with --dry-run): push main and the tag atomically (never forced), then `gh release create` with
     the wheel, its `.sha256` and `mnem-core.txt`. Release notes: the version's CHANGELOG section.

No CI runs this (CONTRIBUTING.md: no CI configuration that publishes). It uses the person's own `gh`/git auth.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUBLIC = "mnemproject/mnem-core"
PUBLIC_URL = f"https://github.com/{PUBLIC}.git"
CACHE = os.path.expanduser(os.environ.get("MNEM_CORE_PUBLIC_CACHE", "~/mnem-work/mnem-core-public"))
OUT = os.path.join(REPO, "dist", "release")
AUTHOR = {"GIT_AUTHOR_NAME": "mnem", "GIT_AUTHOR_EMAIL": "info@mnem.com",
          "GIT_COMMITTER_NAME": "mnem", "GIT_COMMITTER_EMAIL": "info@mnem.com"}
AUDIT_WORDS = ("mummai", "portkey", "run.app", "@gmail.com", "mnembyte", "arann")


class Fail(Exception):
    pass


def run(cmd, cwd=REPO, env=None, check=True) -> str:
    out = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env={**os.environ, **(env or {})})
    if check and out.returncode != 0:
        raise Fail(f"{' '.join(cmd)} failed:\n{out.stdout}{out.stderr}")
    return out.stdout.strip()


def say(msg: str) -> None:
    print(msg, flush=True)


def deny_words() -> list[str]:
    """The one list, read from tests/test_public_tree.py (stored reversed there) without importing pytest."""
    import ast
    tree = ast.parse(open(os.path.join(REPO, "tests", "test_public_tree.py")).read())
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "_REVERSED":
            return [w[::-1] for w in ast.literal_eval(node.value)]
    raise Fail("tests/test_public_tree.py has no _REVERSED list")


def guard() -> tuple[str, str]:
    if run(["git", "status", "--porcelain", "--untracked-files=no"]):
        raise Fail("the working tree has changes: publish from a commit")
    run(["git", "fetch", "-q", "origin", "main"])
    head, main = run(["git", "rev-parse", "HEAD"]), run(["git", "rev-parse", "origin/main"])
    if head != main:
        raise Fail(f"HEAD {head[:12]} is not origin/main {main[:12]}: publish what is merged")
    pv = re.search(r'^version = "([^"]+)"', open(os.path.join(REPO, "pyproject.toml")).read(), re.M).group(1)
    iv = re.search(r'__version__ = "([^"]+)"',
                   open(os.path.join(REPO, "src", "mnem_core", "__init__.py")).read()).group(1)
    if pv != iv:
        raise Fail(f"pyproject says {pv}, __init__ says {iv}")
    if not re.fullmatch(r"\d+\.\d+\.\d+", pv):
        raise Fail(f"version {pv} is not M.N.P")
    tags = run(["git", "ls-remote", "--tags", PUBLIC_URL, f"v{pv}"], check=False)
    if tags:
        raise Fail(f"v{pv} already exists on {PUBLIC}: a published version is never replaced; bump the version")
    return head, pv


def audit() -> None:
    files = run(["git", "ls-files", "-z"]).split("\0")
    deny = [w.lower().encode() for w in deny_words()]
    refused, hits = [], {w: [] for w in AUDIT_WORDS}
    for f in filter(None, files):
        p = os.path.join(REPO, f)
        if os.path.islink(p):
            refused.append(f"{f}: symlink")
            continue
        data = open(p, "rb").read().lower()
        refused += [f"{f}: deny word" for w in deny if w in data]
        for w in AUDIT_WORDS:
            if w.encode() in data:
                hits[w].append(f)
    if refused:
        raise Fail("refused:\n  " + "\n  ".join(refused))
    say(f"audit: {len(files) - 1} tracked files, no deny word")
    for w, fs in hits.items():
        if fs:
            say(f"audit: '{w}' in {len(fs)} file(s): {', '.join(fs[:6])}{' …' if len(fs) > 6 else ''}")


def build(cwd: str) -> tuple[str, str]:
    run(["./scripts/build_wheel.sh"], cwd=cwd)
    whl = [f for f in os.listdir(os.path.join(cwd, "dist")) if f.endswith(".whl")]
    if len(whl) != 1:
        raise Fail(f"expected one wheel in {cwd}/dist, found {whl}")
    path = os.path.join(cwd, "dist", whl[0])
    return path, hashlib.sha256(open(path, "rb").read()).hexdigest()


def notes(version: str, sha: str) -> str:
    text = open(os.path.join(REPO, "CHANGELOG.md")).read()
    m = re.search(rf"^## {re.escape(version)}\b.*?\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    body = m.group(1).strip() if m else "(no CHANGELOG entry)"
    return (f"{body}\n\nInstall by hash: put `mnem-core.txt` (below) in a directory with the wheel and run\n"
            f"`pip install --no-index --find-links . --no-deps --require-hashes -r mnem-core.txt`.\n\n"
            f"Rebuild and compare: `scripts/build_wheel.sh` at this tag gives the same sha256.\n\nsource {sha}")


def snapshot(sha: str, version: str) -> str:
    if not os.path.isdir(os.path.join(CACHE, ".git")):
        os.makedirs(os.path.dirname(CACHE), exist_ok=True)
        run(["git", "clone", "-q", PUBLIC_URL, CACHE], cwd=os.path.dirname(CACHE))
    run(["git", "fetch", "-q", "--tags", "origin"], cwd=CACHE, check=False)
    has_main = bool(run(["git", "ls-remote", "--heads", "origin", "main"], cwd=CACHE))
    if has_main:
        run(["git", "checkout", "-q", "-B", "main", "origin/main"], cwd=CACHE)
        last = run(["git", "log", "-1", "--format=%B"], cwd=CACHE)
        if "source " not in last:
            raise Fail(f"{PUBLIC} main's last commit was not made by this script (someone pushed by hand): stop")
    else:  # an empty public repo: start an orphan, dropping any main a dry run left in the cache
        run(["git", "checkout", "-q", "--orphan", "snapshot-tmp"], cwd=CACHE)
        run(["git", "branch", "-D", "main"], cwd=CACHE, check=False)
    run(["git", "read-tree", "--empty"], cwd=CACHE)  # clear the index; the files go next
    for e in os.listdir(CACHE):
        if e != ".git":
            p = os.path.join(CACHE, e)
            shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
    archive = subprocess.run(["git", "archive", sha], cwd=REPO, capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", CACHE], input=archive, check=True)
    run(["git", "add", "-A"], cwd=CACHE)
    when = run(["git", "log", "-1", "--format=%cI", sha])
    env = {**AUTHOR, "GIT_AUTHOR_DATE": when, "GIT_COMMITTER_DATE": when}
    run(["git", "commit", "-q", "-m", f"mnem-core {version}\n\nThe tracked tree of mnem-core at {sha[:12]}.\n\n"
         f"source {sha}"], cwd=CACHE, env=env)
    run(["git", "branch", "-M", "main"], cwd=CACHE)
    run(["git", "tag", "-d", f"v{version}"], cwd=CACHE, check=False)  # a dry run's; the guard checked the remote
    run(["git", "tag", "-a", f"v{version}", "-m", f"mnem-core {version}\n\nsource {sha}"], cwd=CACHE, env=env)
    return run(["git", "rev-parse", "HEAD"], cwd=CACHE)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dry-run", action="store_true", help="build and check here; push nothing")
    a = ap.parse_args()
    try:
        sha, version = guard()
        say(f"source {sha[:12]} → mnem-core {version}")
        audit()
        whl, digest = build(REPO)
        os.makedirs(OUT, exist_ok=True)
        name = os.path.basename(whl)
        shutil.copy(whl, os.path.join(OUT, name))
        with open(os.path.join(OUT, name + ".sha256"), "w") as f:
            f.write(f"{digest}  {name}\n")
        with open(os.path.join(OUT, "mnem-core.txt"), "w") as f:
            f.write(f"mnem-core=={version} --hash=sha256:{digest}\n")
        say(f"built {name}: sha256 {digest}")
        public = snapshot(sha, version)
        _, digest2 = build(CACHE)
        if digest2 != digest:
            raise Fail(f"the snapshot rebuilds to {digest2}, not {digest}: the public tag would not reproduce")
        say(f"snapshot {public[:12]} in {CACHE} rebuilds the same wheel")
        if a.dry_run:
            say(f"DRY RUN: would push main + v{version} to {PUBLIC} and release {name}; nothing left this machine")
            return 0
        run(["git", "push", "--atomic", "origin", "main", f"v{version}"], cwd=CACHE)
        say(f"pushed main + v{version} → {PUBLIC} ({public[:12]})")
        nf = os.path.join(OUT, "NOTES.md")
        open(nf, "w").write(notes(version, sha))
        run(["gh", "release", "create", f"v{version}", "-R", PUBLIC, "--verify-tag", "--title",
             f"mnem-core {version}", "--notes-file", nf, os.path.join(OUT, name),
             os.path.join(OUT, name + ".sha256"), os.path.join(OUT, "mnem-core.txt")])
        say(f"release v{version} created on {PUBLIC}")
        return 0
    except Fail as e:
        say(f"FAILED: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
