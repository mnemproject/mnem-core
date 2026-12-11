"""Every runtime data file under the bundle directories is covered by a package-data glob, so `pip install` ships it.

`schema._BUNDLE` reads `mnem_core/schemas/yettagam/*.ytype` from disk at runtime; a file no glob matches would be
dropped from the wheel and the gate would fail with FileNotFoundError only in an installed copy (the intake-image class).
"""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "mnem_core"


def _regex(pat):
    out, i = [], 0
    while i < len(pat):
        if pat.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3
        elif pat[i] == "*":
            out.append("[^/]*"); i += 1
        else:
            out.append(re.escape(pat[i])); i += 1
    return re.compile("".join(out) + r"\Z")


def test_every_bundled_data_file_matches_a_package_data_glob():
    pats = [_regex(p) for p in tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["setuptools"]["package-data"]["mnem_core"]]
    dirs = [d for d in PKG.iterdir() if d.is_dir() and not (d / "__init__.py").exists() and d.name != "__pycache__"]
    assert (PKG / "schemas" / "yettagam" / "base.ytype").is_file()
    missing = [str(f.relative_to(PKG)) for d in dirs for f in d.rglob("*") if f.is_file() and f.suffix not in (".pyc", ".py")
               and not any(p.match(str(f.relative_to(PKG))) for p in pats)]
    assert missing == []
