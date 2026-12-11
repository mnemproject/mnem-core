#!/usr/bin/env python3
"""Move one layer of modules from the archivist into mnem-core, history kept.

Stdlib only (Python 3.11+). Needs `git` and `git-filter-repo` on PATH. Reads only .py/.json source of
the archivist; touches no key, vault or network (the clone is local). Never pushes, tags or publishes.
Full walk-through: docs/moving-a-layer.md. The layers are scripts/layers.json (plan Appendices A and C).

  move_layer.py plan    --layer 1 --archivist PATH
  move_layer.py extract --layer 1 --archivist PATH --work DIR  [--data] [--extra-path SRC:DEST ...]
  move_layer.py merge   --layer 1 --work DIR --core PATH
  move_layer.py shim    --layer 1 --archivist-clone PATH [--alias MODULE ...]

plan     print the path mapping (source -> destination) for the layer. Changes nothing.
extract  fresh `git clone --no-local` of the archivist into DIR/extract-<layer>, then `git filter-repo`
         keeps only the layer's files (and the paths they had earlier in history) and renames them to
         src/mnem_core/<mod>.py (tests -> tests/). The original archivist is never modified.
merge    in the mnem-core checkout, on a new branch move-layer-<layer>: fetch the rewritten history and
         `git merge --allow-unrelated-histories` it. The tree is unchanged by the merge except for the
         new files. No push.
shim     in a CLONE of the archivist (new branch core-layer-<layer>): replace each moved module by a
         re-export of mnem_core.<mod> (`__all__` kept, private names the archivist uses re-imported) and
         `git rm` the tests that moved. Commits. No push.

Mapping: content.<m> -> src/mnem_core/<m>.py; physical.<m> -> src/mnem_core/<m>.py;
mnembook.<m> -> src/mnem_core/mnembook/<m>.py (it has a `client` and a `transport` that would clash with
content.transport); tests services/<pkg>/tests/test_<m>*.py -> tests/ (mnembook: tests/mnembook/).
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAYERS = json.loads((HERE / "layers.json").read_text())["layers"]
PKGS = ("content", "physical", "mnembook")
DATA_DIRS = ("schemas", "taxonomies", "wordlists")  # content/<dir>, move with --data (plan Appendix A)


def run(cmd, cwd=None, check=True, capture=True):
    r = subprocess.run(cmd, cwd=cwd, text=True, capture_output=capture)
    if check and r.returncode:
        sys.exit(f"command failed ({r.returncode}): {' '.join(map(str, cmd))}\n{r.stdout}{r.stderr}")
    return r.stdout.strip() if capture else ""


def git(cwd, *a, **kw):
    return run(["git", *a], cwd=cwd, **kw)


def require_filter_repo():
    if run(["git", "filter-repo", "--version"], check=False).strip() == "":
        sys.exit("git-filter-repo not found. `pip install git-filter-repo` into a scratch venv and put its bin on PATH.")


def src_dir(pkg):
    return f"services/{pkg}/{pkg}"


def dest_module(mod):
    pkg, name = mod.split(".")
    return f"src/mnem_core/mnembook/{name}.py" if pkg == "mnembook" else f"src/mnem_core/{name}.py"


def tests_dir(pkg):
    return f"services/{pkg}/tests"


def dest_test(pkg, fname):
    return f"tests/mnembook/{fname}" if pkg == "mnembook" else f"tests/{fname}"


def layer_modules(layer):
    if layer not in LAYERS:
        sys.exit(f"unknown layer {layer!r}; known: {', '.join(LAYERS)}")
    return LAYERS[layer]


def all_mods(universe):
    return [f"{p}.{m}" for p, ms in universe.items() for m in ms]


def named_modules(src: str, universe) -> set[str]:
    """Archivist modules (pkg.mod) a test source names: `from content.m import`, `content.m` in code or strings,
    `from content import a, b`."""
    out = set()
    for pkg, mods in universe.items():
        for m in re.findall(rf"\b{pkg}\.(\w+)", src):
            if m in mods:
                out.add(f"{pkg}.{m}")
        # a bare `from pkg import a, b as c` stays on one line; only a parenthesised list may span lines (otherwise the
        # next `from pkg import ...` line would be swallowed as names)
        for paren, bare in re.findall(rf"from {pkg} import (?:\(([\w, \n]+)\)|([\w, ]+))", src):
            names = paren or bare
            out |= {f"{pkg}.{n.strip().split(' as ')[0].strip()}" for n in names.replace("\n", ",").split(",")
                    if n.strip().split(" as ")[0].strip() in mods}
    return out


def reaches_outside_service(src: str) -> bool:
    """A test that climbs out of its service dir (`Path(__file__).resolve().parents[3]`, or three or more nested `os.path.dirname(`: the archivist's `ops/`, `docs/`...)
    cannot run from core's tests/: `parents[2]` and up leave the repo. It stays in the archivist."""
    return bool(re.search(r"__file__[^\n]*\.parents\[([2-9])\]", src)
                or re.search(r"(?:(?:os\.path\.)?dirname\(\s*){3,}[^\n]*__file__", src))   # dirname(dirname(dirname(abspath(__file__))))


def mapping(archivist: Path, layer: str, ref: str, with_data: bool, core: Path | None = None):
    """[(source path, dest path)] at `ref` of the archivist repo, plus warnings."""
    mods = layer_modules(layer)
    pairs, warns = [], []
    ls = lambda p: git(archivist, "ls-tree", "-r", "--name-only", ref, "--", p).splitlines()
    universe: dict[str, list[str]] = {}
    for pkg in PKGS:
        universe[pkg] = [Path(f).stem for f in ls(src_dir(pkg) + "/") if f.endswith(".py") and "/" not in f[len(src_dir(pkg)) + 1:]]
    for mod in mods:
        pkg, name = mod.split(".")
        s = f"{src_dir(pkg)}/{name}.py"
        if not ls(s):
            sys.exit(f"{mod}: {s} not in {ref} of the archivist (already moved, or the plan is out of date)")
        pairs.append((s, dest_module(mod)))
    chosen = {m.split(".")[1] for m in mods}
    for pkg in {m.split(".")[0] for m in mods}:
        td = tests_dir(pkg)
        for f in ls(td + "/"):
            fname = f[len(td) + 1:]
            if "/" in fname or not (fname.startswith("test_") and fname.endswith(".py")):
                continue
            stem = fname[len("test_"):-3]
            # a test belongs to the LONGEST module name it starts with (test_commit_root.py is commit_root's, not commit's)
            owners = [m for m in universe[pkg] if stem == m or stem.startswith(m + "_")]
            owner = max(owners, key=len) if owners else None
            if owner in chosen and f"{pkg}.{owner}" in mods:
                src = git(archivist, "show", f"{ref}:{f}")
                # helpers the test imports from its own dir (`from _invkit import ...`): what they name counts too
                for h in re.findall(r"(?m)^\s*(?:from|import) (_\w+|conftest)\b", src):
                    hp = f"{td}/{h}.py"
                    if ls(hp):
                        src += "\n" + git(archivist, "show", f"{ref}:{hp}")
                if reaches_outside_service(src):
                    warns.append(f"held back {fname}: it reads files outside the service (parents[N] of __file__, e.g. ops/)")
                    continue
                need = sorted(named_modules(src, universe)
                              - set(mods) - {m for m in all_mods(universe) if core and (core / dest_module(m)).exists()})
                if need:  # it exercises a module that is not in core yet: it stays in the archivist for now
                    warns.append(f"held back {fname}: it names {', '.join(need)}, which are not in core yet")
                    continue
                pairs.append((f, dest_test(pkg, fname)))
    # a moved test that a staying test imports (`from test_client import ...`) must stay too
    changed = True
    while changed:
        changed = False
        for pkg in {m.split(".")[0] for m in mods}:
            td = tests_dir(pkg)
            moving = {s for s, _ in pairs}
            files = [f for f in ls(td + "/") if f.endswith(".py") and "/" not in f[len(td) + 1:]]
            for s_, d_ in list(pairs):
                if not s_.startswith(td + "/test_"):
                    continue
                stem = Path(s_).stem
                users = [u for u in files if u not in moving and re.search(rf"(?m)^\s*(?:from|import) {stem}\b", git(archivist, "show", f"{ref}:{u}"))]
                if users:
                    pairs.remove((s_, d_))
                    warns.append(f"held back {Path(s_).name}: {', '.join(Path(u).name for u in users)} import it and stay")
                    changed = True
    if with_data:  # True: all three directories; or the tuple of the ones this layer's modules read (`--data-dir schemas`)
        for d in (DATA_DIRS if with_data is True else with_data):
            for f in ls(f"{src_dir('content')}/{d}/"):
                pairs.append((f, "src/mnem_core/" + f[len(src_dir("content")) + 1:]))
    extras = suggest_extras(archivist, ref, pairs, core)
    if extras:
        warns.append("helpers/fixtures the moved tests mention (NOT moved unless you pass --auto-extras or --extra-path SRC:DEST):\n    "
                     + "\n    ".join(f"{s}  ->  {d}" for s, d in extras))
    return pairs, warns


def suggest_extras(archivist: Path, ref: str, pairs, core: Path | None = None):
    """Test helpers and fixtures the moved tests mention by name: files/dirs of the tests dir that are not
    test_*.py (conftest.py, _helpers.py, vectors/, *.hex ...). A name found in a moved test's source counts,
    so this over-suggests rather than misses; the person trims it. Returns [(src, dest)] not already in pairs."""
    have = {s for s, _ in pairs}
    found = {}
    for pkg in PKGS:
        td = tests_dir(pkg)
        moved = [(s, d) for s, d in pairs if s.startswith(td + "/test_")]
        if not moved:
            continue
        entries = [f for f in git(archivist, "ls-tree", "-r", "--name-only", ref, "--", td + "/").splitlines()
                   if not Path(f).name.startswith("test_") and "__pycache__" not in f]
        top = {}  # first path component below tests/ -> files
        for f in entries:
            top.setdefault(f[len(td) + 1:].split("/")[0], []).append(f)
        srcs = "\n".join(git(archivist, "show", f"{ref}:{s}") for s, _ in moved)
        for name, files in top.items():
            stem = name[:-3] if name.endswith(".py") else name
            if name == "conftest.py" or re.search(rf"\b{re.escape(stem)}\b", srcs) or name in srcs:
                for f in files:
                    if f not in have and not (core and (core / dest_test(pkg, f[len(td) + 1:])).exists()):
                        found[f] = dest_test(pkg, f[len(td) + 1:])
    return sorted(found.items())


def historical_paths(archivist: Path, ref: str, path: str):
    """Every path the file had in history (follows renames), newest first."""
    out = git(archivist, "log", "--follow", "--name-only", "--format=", ref, "--", path)
    seen = []
    for p in out.splitlines():
        if p and p not in seen:
            seen.append(p)
    return seen


def check_ref(archivist: Path, ref: str, allow_stale: bool):
    """Refuse a local branch that is behind origin: the real archivist's `main` is often stale."""
    r = run(["git", "rev-parse", "--verify", "-q", f"origin/{ref}"], cwd=archivist, check=False)
    behind = r and r != git(archivist, "rev-parse", ref) and subprocess.run(
        ["git", "merge-base", "--is-ancestor", ref, f"origin/{ref}"], cwd=archivist).returncode == 0
    if behind and not allow_stale:
        sys.exit(f"{ref} is behind origin/{ref} in {archivist}: use a fresh clone at origin/{ref} (or --allow-stale)")


def cmd_plan(a):
    check_ref(Path(a.archivist), a.ref, a.allow_stale)
    pairs, warns = mapping(Path(a.archivist), a.layer, a.ref, tuple(a.data_dir) or a.data, Path(a.core) if a.core else None)
    for s, d in pairs:
        print(f"{s}  ->  {d}")
    print(f"\n{len(pairs)} files in layer {a.layer}")
    for w in warns:
        print("note:", w)


def cmd_extract(a):
    require_filter_repo()
    archivist, work = Path(a.archivist).resolve(), Path(a.work).resolve()
    check_ref(archivist, a.ref, a.allow_stale)
    core = Path(a.core).resolve() if a.core else None
    pairs, warns = mapping(archivist, a.layer, a.ref, tuple(a.data_dir) or a.data, core)
    if a.auto_extras:
        pairs += suggest_extras(archivist, a.ref, pairs, core)
    for e in a.extra_path or []:
        s, _, d = e.partition(":")
        if not d or not git(archivist, "ls-tree", "--name-only", a.ref, "--", s):
            sys.exit(f"--extra-path {e!r}: need SRC:DEST with SRC present at {a.ref}")
        pairs.append((s, d))
    dests = [d for _, d in pairs]
    if len(set(dests)) != len(dests):
        sys.exit("two sources map to one destination; refusing")
    clone = work / f"extract-{a.layer}"
    if clone.exists():
        sys.exit(f"{clone} exists; remove it first (it is a scratch clone, never the real archivist)")
    work.mkdir(parents=True, exist_ok=True)
    git(work, "clone", "--no-local", "--quiet", "--branch", a.ref, str(archivist), str(clone))
    args = []
    for s, d in pairs:
        if d.startswith("src/") and s.endswith(".py"):
            hist = historical_paths(clone, "HEAD", s)  # earlier names of the same file: same destination
        else:
            hist = [s]
        for h in hist:
            args += ["--path", h, "--path-rename", f"{h}:{d}"]
    git(clone, "filter-repo", *args)  # a fresh clone: filter-repo needs no --force
    fr = clone / ".git" / "filter-repo"
    if (fr / "commit-map").exists():  # old hash -> new hash, kept as a record of what moved
        shutil.copy(fr / "commit-map", work / f"commit-map-{a.layer}.txt")
    n = git(clone, "rev-list", "--count", "HEAD")
    print(f"extracted layer {a.layer}: {len(pairs)} files, {n} commits in {clone}")
    print(f"branch: {git(clone, 'rev-parse', '--abbrev-ref', 'HEAD')}")
    for w in warns:
        print("note:", w)


def cmd_merge(a):
    core, clone = Path(a.core).resolve(), Path(a.work).resolve() / f"extract-{a.layer}"
    if not clone.exists():
        sys.exit(f"{clone} missing: run extract first")
    if git(core, "status", "--porcelain"):
        sys.exit("mnem-core working tree is not clean")
    cur = git(core, "rev-parse", "--abbrev-ref", "HEAD")  # the new branch starts here; main itself is never committed to
    branch = f"move-layer-{a.layer}"
    git(core, "switch", "-c", branch)
    git(core, "fetch", "--quiet", str(clone), "HEAD")
    msg = f"Move layer {a.layer} from mnem-archivist, history kept\n\n(git filter-repo of the archivist; see docs/moving-a-layer.md)"
    git(core, "merge", "--allow-unrelated-histories", "--no-ff", "-m", msg, "FETCH_HEAD")
    print(f"merged into {branch} (from {cur}); not pushed")


# ---- the archivist side -------------------------------------------------------------------------------

def private_names_used(root: Path, pkg: str, mod: str):
    """Underscore names other archivist code takes from <pkg>.<mod>: `from pkg.mod import _x`, `m._x` where
    m is an alias of the module, and dotted strings 'pkg.mod._x' (mock.patch targets: use --alias for those)."""
    names, patched = set(), set()
    dotted = re.compile(rf"\b{pkg}\.{mod}\.(_\w+)")
    for p in root.rglob("*.py"):
        if any(x in p.parts for x in (".git", ".venv", "node_modules", "vendor", "__pycache__")):
            continue
        try:
            text = p.read_text()
            tree = ast.parse(text)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        aliases = set()
        in_pkg = p.parent == root / src_dir(pkg)
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom):
                # absolute (`from content.m import _x`) or relative inside the package (`from .m import _x`, level 1)
                inside = n.level == 1 and in_pkg
                this = n.module == f"{pkg}.{mod}" if n.level == 0 else (inside and n.module == mod)
                pkg_itself = n.module == pkg if n.level == 0 else (inside and n.module is None)
                if this:
                    names |= {x.name for x in n.names if x.name.startswith("_") and not x.name.startswith("__")}
                elif pkg_itself:
                    aliases |= {x.asname or x.name for x in n.names if x.name == mod}
            elif isinstance(n, ast.Import):
                aliases |= {x.asname for x in n.names if x.name == f"{pkg}.{mod}" and x.asname}
        for n in ast.walk(tree):
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in aliases \
                    and n.attr.startswith("_") and not n.attr.startswith("__"):
                names.add(n.attr)
        for al in aliases:  # monkeypatch.setattr(alias, "_x", ...) / patch.object(alias, "_x") / getattr(alias, "_x")
            for m in re.finditer(rf"(?:setattr|patch\.object|getattr)\(\s*{re.escape(al)}\s*,\s*[\"'](_\w+)[\"']", text):
                (patched if "getattr" not in m.group(0) else names).add(m.group(1))
        for m in dotted.finditer(text):
            (patched if "patch" in text[max(0, m.start() - 60):m.start()] or "setattr" in text[max(0, m.start() - 60):m.start()] else names).add(m.group(1))
    own = (root / src_dir(pkg) / f"{mod}.py").read_text()
    real = lambda ns: sorted(n for n in ns if re.search(rf"(?m)^(?:def |class |async def )?{re.escape(n)}\b|^\s*(?:def|class) {re.escape(n)}\b|\b{re.escape(n)}\s*=", own))
    return real(names | patched), real(patched)  # a name only mentioned in a comment is dropped


def shim_text(pkg, mod, privates, alias):
    target = f"mnem_core.mnembook.{mod}" if pkg == "mnembook" else f"mnem_core.{mod}"
    if alias:
        # the old name becomes the core module itself: private names, globals and monkeypatches all keep working
        return (f'"""Moved to mnem-core: {target}. This name is an alias of it."""\n'
                f"import sys as _sys\nimport {target} as _m\n_sys.modules[__name__] = _m\n")
    lines = [f'"""Moved to mnem-core: {target}. Re-export kept for one release (plan B1)."""',
             f"from {target} import *  # noqa: F401,F403",
             f"import {target} as _m",
             "__all__ = list(getattr(_m, '__all__', [n for n in dir(_m) if not n.startswith('_')]))"]
    # a public function/class the core module defines but leaves out of its __all__ is still importable from the old home
    lines.append("globals().update({_n: _v for _n, _v in vars(_m).items() if not _n.startswith('_') and _n not in globals()"
                 " and getattr(_v, '__module__', None) == _m.__name__})")
    if privates:
        lines.append(f"from {target} import {', '.join(privates)}  # noqa: F401  (private names other archivist code imports)")
    lines.append("del _m")
    return "\n".join(lines) + "\n"


def cmd_shim(a):
    root = Path(a.archivist_clone).resolve()
    if git(root, "status", "--porcelain"):
        sys.exit("the archivist clone is not clean")
    if (root / ".git").is_file() or not (root / ".git").exists():
        sys.exit("expected a normal clone (with its own .git directory)")
    pairs, _ = mapping(root, a.layer, a.ref, False, Path(a.core).resolve() if a.core else None)
    mods = layer_modules(a.layer)
    git(root, "switch", "-c", f"core-layer-{a.layer}")
    report = []
    for mod in mods:
        pkg, name = mod.split(".")
        priv, patched = private_names_used(root, pkg, name)
        alias = mod in (a.alias or [])
        if patched and not alias:
            report.append(f"{mod}: patched/set by name in tests {patched}; the star shim will not carry the patch into core, use --alias {mod}")
        # the shim must not re-import the file we are about to overwrite: it imports mnem_core
        (root / src_dir(pkg) / f"{name}.py").write_text(shim_text(pkg, name, priv, alias))
        git(root, "add", f"{src_dir(pkg)}/{name}.py")
    for s, d in pairs:
        if d.startswith("tests/"):
            git(root, "rm", "-q", s)
    git(root, "commit", "-q", "-m", f"Layer {a.layer}: re-export {len(mods)} modules from mnem_core\n\n"
        "Each moved module is now a re-export of mnem_core.<mod>; the tests that moved are removed here.\n"
        "Needs `mnem-core` installed (add it to the service's dependencies).")
    print(f"commit on core-layer-{a.layer}: {len(mods)} shims; not pushed")
    for r in report:
        print("WARN", r)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("plan", cmd_plan), ("extract", cmd_extract), ("merge", cmd_merge), ("shim", cmd_shim)):
        p = sub.add_parser(name)
        p.add_argument("--layer", required=True, help=f"one of: {', '.join(LAYERS)}")
        p.add_argument("--ref", default="main", help="archivist branch to take the files from (default main)")
        p.set_defaults(fn=fn)
        if name in ("plan", "extract"):
            p.add_argument("--archivist", required=True, help="path to the archivist checkout (read only)")
            p.add_argument("--core", help="mnem-core checkout: skip helpers/fixtures it already has")
            p.add_argument("--allow-stale", action="store_true", help="accept a local branch that differs from origin")
            p.add_argument("--data", action="store_true", help="also move content/{schemas,taxonomies,wordlists}")
            p.add_argument("--data-dir", action="append", default=[], choices=DATA_DIRS,
                           help="move only this content/<dir> (repeatable): a layer takes the data its modules read, no more")
        if name in ("extract", "merge"):
            p.add_argument("--work", required=True, help="scratch directory for the clone")
        if name == "extract":
            p.add_argument("--extra-path", action="append", metavar="SRC:DEST")
            p.add_argument("--auto-extras", action="store_true", help="also move the helpers/fixtures that plan lists")
        if name == "merge":
            p.add_argument("--core", required=True, help="path to the mnem-core checkout")
        if name == "shim":
            p.add_argument("--archivist-clone", required=True, help="a CLONE of the archivist (a branch is created and committed)")
            p.add_argument("--core", help="mnem-core checkout (with the layer merged): tests held back as in plan/extract")
            p.add_argument("--this-is-a-clone", action="store_true", required=True, help="you confirm the path is a throwaway clone, not the real checkout")
            p.add_argument("--alias", action="append", metavar="MODULE", help="make this old module name an alias of the core module")
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
