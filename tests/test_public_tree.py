"""Keep the tracked tree free of personal / tenant identifiers (the words are stored reversed)."""
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_REVERSED = ["hsengiv", "naseradnus", "navokatem", "idoklayi", "iamidap", "tenehtnisdnalsi", "609994-menm", "-t-menm", ".841.01", "@layi", "@iem"]
DENY = [w[::-1] for w in _REVERSED]


def test_tracked_files_have_no_deny_words():
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("not a git checkout")
    hits = []
    for rel in filter(None, out.decode().split("\0")):
        p = ROOT / rel
        if not p.is_file():
            continue
        data = p.read_bytes().lower()
        hits += [f"{rel}:{w}" for w in DENY if w.encode() in data]
    assert not hits, "deny words in tracked files:\n" + "\n".join(hits)
