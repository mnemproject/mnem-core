#!/usr/bin/env python3
"""Measure what the listed modules import from outside the standard library and outside core.

  measure_deps.py ARCHIVIST_CHECKOUT LAYERS_JSON

Pure `ast`: nothing is imported or executed. Reports, per third-party top-level name, whether it
is imported at module level (a hard dependency) or only inside a function / try block (optional).
Reads only .py source of the listed modules; touches no key or vault.
"""
import ast, json, sys
from pathlib import Path

PKG_DIR = {"content": "services/content/content", "mnembook": "services/mnembook/mnembook",
           "physical": "services/physical/physical"}


def classify(tree):
    """yield (top-level name, 'hard'|'soft') for every import in the tree."""
    def walk(node, soft):
        for ch in ast.iter_child_nodes(node):
            s = soft or isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Try))
            if isinstance(ch, ast.Import):
                for a in ch.names:
                    yield a.name.split(".")[0], s
            elif isinstance(ch, ast.ImportFrom) and ch.level == 0 and ch.module:
                yield ch.module.split(".")[0], s
            else:
                yield from walk(ch, s)
    return walk(tree, False)


def main(root, layers):
    mods = [m for ms in json.load(open(layers)).values() for m in ms]
    hard, soft = {}, {}
    for m in mods:
        pkg, name = m.split(".")
        p = Path(root, PKG_DIR[pkg], name + ".py")
        for top, s in classify(ast.parse(p.read_text())):
            if top in sys.stdlib_module_names or top in PKG_DIR or top in ("mnem_core", "__future__"):
                continue
            (soft if s else hard).setdefault(top, set()).add(m)
    for title, d in (("HARD (module-level, not in try)", hard), ("SOFT (function-level or in try)", soft)):
        print(title)
        for k in sorted(d):
            if title.startswith("SOFT") and k in hard:
                continue
            print(f"  {k:22s} {len(d[k]):3d}  {', '.join(sorted(d[k]))[:150]}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
