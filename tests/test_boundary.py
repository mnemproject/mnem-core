"""mnem-core imports nothing from the archivist: every `content`, `mnembook`, `physical`, ... name is gone (B10)."""
import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "mnem_core"
ARCHIVIST = {"content", "mnembook", "physical", "bootstrap", "index", "intake", "custodian_toolbox", "principal_registry",
             "autoapprover", "arann", "concierge", "messenger", "mnembyte", "postoffice", "residents", "loops"}


def test_no_module_imports_an_archivist_package():
    bad = []
    for p in sorted(SRC.rglob("*.py")):
        for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else \
                [n.module] if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module else []
            bad += [f"{p.relative_to(SRC)}: {x}" for x in names if x.split(".")[0] in ARCHIVIST]
    assert bad == []
