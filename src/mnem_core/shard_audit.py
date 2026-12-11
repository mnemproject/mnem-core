"""Codebook commit audit — the compliance record embedded in the SIGNED `summary` of a commit yObj.

Two checks, one report, so every codebook version carries proof of how it writes:

  A · SHARDING — every logical path the codebook creates is of ≥1 sharded YFF type (no unbounded flat
      folder). Built on the YFF vocabulary (`content.yff`) plus the shapes apps compose from it; YFF-0 flat
      is the growth anti-pattern, and the sharded buckets fall into exactly TWO FAMILIES —
        · UUID/HASH (`FAMILY_UUID`): a SHORT fixed-width fan-out token — YFF-4 `<aa>/<bb>` blake3 hex, OR a
          2-char id/username PREFIX (e.g. the drive service's id/username shards). The key IS the shard.
        · TIME (`FAMILY_TIME`): YFF-1 weekly `W<week>` / YFF-2 monthly `<YYYY-MM>` / YFF-3 daily, the fuller
          `<YYYY-MM-DD>` and `<YYYY-MM-DD-HH-MM>` date/datetime buckets, optionally with a finer numeric
          sub-bucket (`FAMILY_NUMERIC` — a minute/second/entity-id below a coarser shard).
      A compliant growing folder's IMMEDIATE PARENT is a bucket of one of those families. Reliable on
      ACTUAL leaf paths (a commit's changed paths), where shard segments are literal (`ab`, `2026-07`, `27`).

  B · WRITE-THROUGH-THE-COMMIT-ENGINE — every archive write funnels through the ONE shared commit engine
      (`content.commit.build_commit` / `content.commit_root` → `update_custodian_metadata`) via a
      sanctioned front-end (kilai worktree-push OR session_write batched-commit). A RAW write — a bare
      `stack.file`/`archiver.archive` with a hand-rolled `update_custodian_metadata` that bypasses
      `commit_root`/`build_commit` — is flagged for migration onto a sanctioned front-end. A source-level,
      ADVISORY scan (heuristic): the reliable, hard signal is Check A on actual paths.

PURE: paths + source strings in, a JSON-able report out. `checked_at` is passed BY THE CALLER (the commit
path stamps it) — no wall-clock here, so the audit is deterministic + unit-testable and the report is safe
to place inside the signed commit summary.

KNOWN LIMITATIONS (deliberate, so the `passed` signal is read honestly):
  • Check A keys folders by their TOP-LEVEL segment and does not detect UNBOUNDED GROWTH AT THE ARCHIVE
    ROOT (many distinct `/*.yobj` files). Apps write into folders, not the root, so this is a rare blind
    spot; flagging it would false-positive on legitimate root singletons (`/manifest.yobj`, `/whoami.yobj`).
  • Check B is a heuristic substring scan (ADVISORY) — an incidental front-end marker in a file can suppress
    a raw-write flag, and Check A on actual paths is the hard signal.
"""
from __future__ import annotations

import re
from typing import Iterable, Mapping, Optional

from .yff import REGISTRY  # the shard vocabulary (numbered YFF styles)

RULE_SHARDING = ("every growing folder is sharded (YFF-1 weekly / YFF-2 monthly / YFF-3 daily / "
                 "YFF-4 hash-prefix); flat (YFF-0) only for a BOUNDED set")
RULE_WRITE = ("every archive write funnels through the shared commit engine (build_commit / commit_root) "
              "via a sanctioned front-end (kilai or session_write); a raw bypassing write is flagged")

# ---- Check A: path sharding -------------------------------------------------------------------------
# The taxonomy sorts every sanctioned bucket into exactly one of TWO shard families:
FAMILY_UUID = "uuid/hash"   # YFF-4 <aa>/<bb> blake3 fan-out — the key IS the shard
FAMILY_TIME = "time"        # YFF-1 weekly / YFF-2 monthly / YFF-3 daily (+ a finer numeric sub-bucket)
FAMILY_NUMERIC = "numeric"  # a bare numeric parent — ACCEPTED but AMBIGUOUS (leans to a time sub-bucket)

# Each recognized shard style maps cleanly to one family (the two-family invariant the owner named).
_STYLE_FAMILY = {
    "YFF-1": FAMILY_TIME,       # W<week>
    "YFF-2/3": FAMILY_TIME,     # <YYYY-MM>
    "YFF-3-day": FAMILY_TIME,   # <DD> after <YYYY-MM>
    "date": FAMILY_TIME,        # <YYYY-MM-DD>            (full-date day bucket)
    "datetime": FAMILY_TIME,    # <YYYY-MM-DD-HH-MM…>     (finer time bucket)
    "YFF-4": FAMILY_UUID,       # <aa>/<bb> hex OR a 2-char id/username PREFIX
    "numeric": FAMILY_NUMERIC,  # a bare numeric sub-bucket (minute/second/entity id)
}

# Literal shard-segment shapes. The TIME family mirrors `yff.shard(...)` (yff.py:84-96) plus the fuller
# date/datetime buckets apps compose from it (e.g. a post path `/<YYYY>/W<week>/<YYYY-MM-DD>/
# <YYYY-MM-DD-HH-MM>/…`). The UUID/HASH family is a SHORT fixed-width fan-out token: a hex pair (yff.shard(4)
# blake3) OR a 2-char id/username PREFIX (e.g. a first-4-chars id shard, or a <u0:2> username shard with a
# '-' pad — so a short username's finest segment can be all-pad, e.g. `--`). The exactly-2-char width IS the
# mechanical-fan-out signal. This carries a KNOWN, ACCEPTED cost: a 2-char SEMANTIC folder (`db`, `js`, `ui`,
# `v1`, `en`…) that grows flat reads as a bucket — a false negative (see the blind-spots note in
# `classify_path`). A ≥3-char semantic name (`documents`, `artifacts`) never matches, so finding-1 (a flat
# folder nested under a shard prefix is still flat) holds for every real-world case seen so far.
_WEEKLY = re.compile(r"^W\d+$")                          # YFF-1  W<week>
_MONTHLY = re.compile(r"^\d{4}-\d{2}$")                  # YFF-2 / the <YYYY-MM> leg of YFF-3
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")               # a full <YYYY-MM-DD> day bucket
_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}(?:-\d{2})+$")  # <YYYY-MM-DD-HH-MM…> finer time bucket
_DAY = re.compile(r"^\d{1,2}$")                          # YFF-3  <DD> (meaningful right after a <YYYY-MM>)
_PREFIX = re.compile(r"^[0-9a-z_-]{2}$")                 # <aa>/<bb> hex OR a 2-char id/username prefix (+pad)


def _shard_style(seg: str, prev_seg: Optional[str]) -> Optional[str]:
    """The shard style of a single path segment (given its predecessor, for the day-after-month case), or
    None if the segment is not a recognized shard bucket. Ordered most-specific-first so a fuller time shape
    wins over a coarser one, and the ambiguous numeric case (a hex pair vs a numeric sub-bucket) resolves to
    `numeric` before the 2-char prefix rule."""
    if _WEEKLY.match(seg):
        return "YFF-1"                                              # weekly  W<week>
    if _DATETIME.match(seg):
        return "datetime"                                          # <YYYY-MM-DD-HH-MM…> finer time bucket
    if _DATE.match(seg):
        return "date"                                              # <YYYY-MM-DD> full-date day bucket
    if _MONTHLY.match(seg):
        return "YFF-2/3"                                           # <YYYY-MM> — monthly, or year-month of daily
    if prev_seg is not None and _MONTHLY.match(prev_seg) and _DAY.match(seg):
        return "YFF-3-day"                                        # <DD> right after <YYYY-MM> ⇒ daily
    if seg.isdigit():
        return "numeric"                                         # a bare numeric sub-bucket (minute/second/id)
    if _PREFIX.match(seg):
        return "YFF-4"                                            # <aa>/<bb> hex or a 2-char id/username prefix
    return None


def is_shard_bucket(segment: str, prev_segment: Optional[str] = None) -> bool:
    """Whether ONE path segment is a mechanical shard bucket (a time bucket, a YFF-4 hex / 2-char prefix
    bucket, or a bare numeric sub-bucket) rather than a folder a person named — the test the index's
    `/folders` call uses to offer curated sub-folders only. `prev_segment` is the segment before it (the
    day-after-month case). Same shapes, same accepted blind spots, as `classify_path`: a 2-char semantic
    name (`db`, `ui`) reads as a bucket."""
    return _shard_style(str(segment or ""), prev_segment) is not None


def classify_path(path: str) -> dict:
    """Classify ONE logical leaf path → `{path, folder, shard_styles, shard_families, parent_family, sharded}`.

    `folder` is the top-level folder (the grouping key); `shard_styles` are ALL YFF shard styles detected in
    the segments between the folder and the leaf, and `shard_families` the two-family set they map to
    ({uuid/hash | time}, for reporting). **`sharded` is True only when the leaf's IMMEDIATE PARENT segment
    is a shard bucket** — a shard high in the path does NOT make an unbounded flat subfolder below it
    compliant (`/tenants/ab/cd/documents/doc.yobj` → parent `documents` is flat, so the growing `documents/`
    folder is NOT sharded). `parent_family` names the family of that immediate-parent bucket (uuid/hash,
    time, or numeric — or None when the parent is flat). Works on an actual instantiated path (literal
    segments); placeholder templates (`/{aa}/{bb}/`) do not classify — audit actual paths (a commit's
    changed paths)."""
    parts = [p for p in path.strip("/").split("/") if p]
    if not parts:
        return {"path": path, "folder": "/", "shard_styles": [], "shard_families": [],
                "parent_family": None, "sharded": False}
    folder = "/" + parts[0]
    middle = parts[1:-1] if len(parts) > 1 else []   # segments strictly between the folder and the leaf
    styles: list[str] = []
    for i, seg in enumerate(middle):
        st = _shard_style(seg, middle[i - 1] if i > 0 else None)
        if st:
            styles.append(st)
    families = sorted({_STYLE_FAMILY[s] for s in styles})
    # The folder that HOLDS the leaf (its immediate parent) must itself be a BUCKET — a mechanical fan-out
    # (a recognized shard style: a time bucket, a hex/2-char-prefix hash bucket, or a bare numeric
    # sub-bucket). This closes the "flat folder nested under a shard prefix" false-negative (a SEMANTIC,
    # alphabetic name like `documents`/`artifacts` — longer than 2 chars — as the immediate parent is NOT a
    # bucket ⇒ flat), while accepting legitimate multi-level shards whose finest level is numeric (e.g.
    # W<week>/<minute>) or a short id/username prefix (the drive service's id / username shards).
    # ACCEPTED BLIND SPOTS (short segments are inherently ambiguous; leaning permissive avoids false-
    # positives on real buckets, and the audit never GATES a write — a wrong verdict only records an inexact
    # note): (1) a NUMERIC entity-id parent that grows flat (`/rooms/5/msg*.yobj`) reads as a bucket;
    # (2) an all-DIGIT hex pair (a 1-in-256 blake3 fan-out segment like `01`) is labelled `numeric` not
    # `uuid/hash` — still a bucket, only the FAMILY tag is imprecise; (3) a 2-char SEMANTIC folder (`db`,
    # `js`, `ui`, `v1`…) that grows flat is a FALSE NEGATIVE — it matches the 2-char prefix-bucket shape.
    # A ≥3-char semantic name never matches (finding-1 holds); the 2-char case is the documented residue.
    parent = middle[-1] if middle else None
    parent_prev = middle[-2] if len(middle) > 1 else None
    parent_style = _shard_style(parent, parent_prev) if parent is not None else None
    parent_family = _STYLE_FAMILY[parent_style] if parent_style is not None else None
    parent_is_bucket = parent_family is not None
    return {"path": path, "folder": folder, "shard_styles": styles, "shard_families": families,
            "parent_family": parent_family, "sharded": parent_is_bucket}


def audit_paths(paths: Iterable[str], *, checked_at: str) -> dict:
    """Check A over a set of ACTUAL leaf paths. Groups by top-level folder and verdicts each: a folder whose
    leaves carry no shard segment AND holds >1 leaf is FLAT-GROWING (a violation); a single-leaf flat folder
    is flat-BOUNDED (fine — a singleton/config). Returns `{folders, violations, rule, checked_at}`."""
    by_folder: dict[str, list[dict]] = {}
    for p in paths:
        c = classify_path(p)
        by_folder.setdefault(c["folder"], []).append(c)
    folders: list[dict] = []
    violations: list[dict] = []
    for folder, cs in sorted(by_folder.items()):
        sharded = all(c["sharded"] for c in cs)
        leaf_count = len(cs)
        styles = sorted({s for c in cs for s in c["shard_styles"]})
        # The shard family(ies) the folder's leaves bucket into — the immediate-parent family is what makes
        # the folder compliant, so report those ({uuid/hash | time | numeric}).
        families = sorted({c["parent_family"] for c in cs if c["parent_family"] is not None})
        flat_growing = (not sharded) and leaf_count > 1
        verdict = "sharded" if sharded else ("flat-growing" if flat_growing else "flat-bounded")
        entry = {"folder": folder, "leaf_count": leaf_count, "styles": styles,
                 "families": families, "verdict": verdict}
        folders.append(entry)
        if flat_growing:
            violations.append({"folder": folder, "leaf_count": leaf_count,
                               "detail": "flat folder with multiple leaves — shard it (YFF-1/2/3/4)"})
    return {"folders": folders, "violations": violations, "rule": RULE_SHARDING, "checked_at": checked_at}


# ---- Check B: write mechanism (source scan, advisory) ----------------------------------------------
# Markers for the sanctioned front-ends + the shared engine, and the raw-anchor smell.
_KILAI = ("push_shallow", "KilaiLocal", "StudioPush", "push_package", "RelayMnembook", ".push(")
_SESSION = ("record_and_schedule", "SessionWriter", "app_session", "commit_window", "session_commit")
_ENGINE = ("anchor_actions", "anchor_actions_delta", "build_commit")
_RAW_ANCHOR = ("update_custodian_metadata", "update_custodian_metadata_with_arikuris")


def classify_write_source(text: str) -> dict:
    """Classify ONE source text's archive-write mechanism(s) by marker presence (heuristic). Returns
    `{kilai, session_write, engine, raw_anchor, raw_suspect}` — `raw_suspect` is True when the file calls a
    raw `update_custodian_metadata` WITHOUT any `anchor_actions`/`build_commit` (i.e. an anchor that appears
    to bypass the shared commit engine — a candidate to migrate onto a front-end)."""
    has = lambda ms: any(m in text for m in ms)  # noqa: E731
    kilai, session, engine = has(_KILAI), has(_SESSION), has(_ENGINE)
    raw_anchor = has(_RAW_ANCHOR)
    # A raw anchor is a SUSPECT only when it is not reached through the shared engine (anchor_actions/
    # build_commit) and not obviously inside a sanctioned front-end module.
    raw_suspect = raw_anchor and not engine and not kilai and not session
    return {"kilai": kilai, "session_write": session, "engine": engine,
            "raw_anchor": raw_anchor, "raw_suspect": raw_suspect}


def audit_write_mechanisms(source_by_file: Mapping[str, str], *, checked_at: str) -> dict:
    """Check B over `{file_path: source_text}`. Per file that writes, records its mechanism(s); flags
    `raw_suspect` files (a raw anchor bypassing the shared engine) as violations to migrate. ADVISORY —
    the hard signal is Check A. Returns `{sites, violations, rule, checked_at}`."""
    sites: list[dict] = []
    violations: list[dict] = []
    for path, text in sorted(source_by_file.items()):
        c = classify_write_source(text)
        if not (c["kilai"] or c["session_write"] or c["engine"] or c["raw_anchor"]):
            continue  # no archive-write markers — not a write site
        mechs = [n for n, k in (("kilai", "kilai"), ("session_write", "session_write"),
                                ("engine", "engine")) if c[k]]
        entry = {"file": path, "mechanisms": mechs, "raw_suspect": c["raw_suspect"]}
        sites.append(entry)
        if c["raw_suspect"]:
            violations.append({"file": path,
                               "detail": "raw update_custodian_metadata not via commit_root/build_commit — "
                                         "route the write through a sanctioned front-end (kilai/session_write)"})
    return {"sites": sites, "violations": violations, "rule": RULE_WRITE, "checked_at": checked_at}


# ---- the combined report (goes into the signed commit summary) -------------------------------------
def build_report(*, paths: Iterable[str], source_by_file: Optional[Mapping[str, str]] = None,
                 checked_at: str) -> dict:
    """The audit report embedded at `commit.summary.audit`. `paths` = the commit's changed leaf paths
    (Check A, reliable); `source_by_file` = the codebook's source texts (Check B, advisory; omit to skip).
    `passed` is the hard gate: no sharding violation AND no raw-write suspect."""
    sharding = audit_paths(paths, checked_at=checked_at)
    report = {"version": 1, "checked_at": checked_at, "sharding": sharding}
    if source_by_file is not None:
        report["write"] = audit_write_mechanisms(source_by_file, checked_at=checked_at)
    write_ok = not report.get("write", {}).get("violations")
    report["passed"] = (not sharding["violations"]) and write_ok
    return report


__all__ = ["classify_path", "audit_paths", "classify_write_source", "audit_write_mechanisms",
           "build_report", "RULE_SHARDING", "RULE_WRITE", "REGISTRY",
           "FAMILY_UUID", "FAMILY_TIME", "FAMILY_NUMERIC"]
