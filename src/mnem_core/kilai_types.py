"""kilai's five book-local yTypes + their validated builders.

The types are BOOK-LOCAL (the `/.ytypes/` mechanism — project_state's proven pattern): a repo book
mints them once at init and every vcs yObj validates against them via the book-local resolver, with
graduation to the global yettagam schema a later YIP once proven. The yObjs themselves are filed
CLEARTEXT (grafted, never sealed) — commit identity must be a pure function of content so
`parents[]`/`tree_kuri` links survive replication and forks, and so closure/fixity stay KEYLESS.

Builders are pure: they take every timestamp/identity as an argument, validate strictly (closed top
level + the book-local schema — a malformed vcs yObj corrupts the repo's DAG, not one leaf), and
return the dict; storing/grafting is the porcelain's act (`content.gitbook`). uuids are
deterministic (uuid5) so re-filing a ref ADVANCES the pointer in place while two distinct commits
never collide (the tree_kuri + author + time are in the uuid seed, and the whole content is in the
kuri).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional
from uuid import UUID, uuid5

from .book_local_types import define_local_type, local_type_path
from .cascade import DEFAULT_LEAF_YTYPE
from .navigate import NotInTree
from .predicates import validate_graph_predicates
from .schema import YObjValidationError, validate_yobj

KILAI_NS = UUID("6b1a19ac-5e2f-4c7d-9e88-37a54b21c04e")

REPO_META_PATH = "/repo/meta/repo.yobj"
REFS_PREFIX = "/repo/refs/"
REFS_HEADS_PREFIX = "/repo/refs/heads/"
REFS_TAGS_PREFIX = "/repo/refs/tags/"
COMMITS_PREFIX = "/repo/commits/"
MERGES_PREFIX = "/repo/merges/"
WORKTREES_PREFIX = "/worktrees/"

VCS_REPO_YTYPE = "/ytypes/vcs_repo/"
VCS_COMMIT_YTYPE = "/ytypes/vcs_commit/"
VCS_REF_YTYPE = "/ytypes/vcs_ref/"
VCS_TAG_YTYPE = "/ytypes/vcs_tag/"
VCS_MERGE_STATE_YTYPE = "/ytypes/vcs_merge_state/"

PROTOCOL_VERSION = "1.0.0"

MERGE_STATUSES = ("open", "resolved", "abandoned")
RESOLUTION_CHOICES = ("ours", "theirs", "delete", "manual")

# No slashes (the yobj_name slug is lossy — resolution keys on the label's last segment, so a
# slash-bearing branch name would collide); dots allowed mid-name, git-refname-like.
BRANCH_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

_KURI = {"type": "string", "x:pattern": "^blake3://[a-f0-9]{64}$"}


def _type_doc(name: str, label: str, description: str, properties: dict, required: list,
              version: str = "1.0.0") -> dict:
    """One of kilai's five book-local type docs. `version` is PER-DOC (defaulting to the version they were
    all minted at) — it used to be hard-coded inside this factory, which made the five impossible to bump
    INDIVIDUALLY even though `local_type_state` upgrades a book strictly per type doc."""
    return {
        "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": version,
        "$role": "type-definition", "name": name, "label": label, "description": description,
        "kind": "concrete", "final": False, "singleton": False,
        "inherits_from": ["/ytypes/base/"],
        "schema": {"type": "object", "properties": properties, "required": required},
    }


VCS_REPO_TYPE_DOC = _type_doc(
    "vcs_repo", "VCS Repo", "kilai: the repo singleton — protocol version + branch policy.",
    {
        "protocol_version": {"type": "string"},
        "default_branch": {"type": "string"},
        "protected_branches": {"type": "array", "items": {"type": "string"}},
        "materialize": {"type": "array", "items": {"type": "string"},
                        "description": "branches projected into /worktrees/ (default branch always)"},
        "heads_sharded": {"type": "boolean"},
    },
    ["protocol_version", "default_branch"],
)

VCS_COMMIT_TYPE_DOC = _type_doc(
    "vcs_commit", "VCS Commit",
    "kilai: one snapshot in the commit DAG — a vtree root plus ordered parents[] (first parent = "
    "the branch merged into), generation-numbered for O(frontier) ancestry walks. The commit oid "
    "is this yObj's own kuri (cleartext canonical JSON — a pure function of content).",
    {
        "tree_kuri": _KURI,
        "parents": {"type": "array", "items": _KURI,
                    "description": "ordered parent commit kuris; [] for a root commit, never null"},
        "generation": {"type": "integer", "minimum": 1,
                       "description": "1 for roots, else 1 + max(parent generations)"},
        "author": {"type": "object",
                   "properties": {"address": {"type": "string"}, "name": {"type": "string"},
                                  "authored_at": {"type": "string", "format": "date-time"}},
                   "required": ["address", "authored_at"],
                   "description": "declarative hint; authoritative provenance is the anchoring extrinsic's signer"},
        "message": {"type": "string"},
        "committed_at": {"type": "string", "format": "date-time"},
        "merge": {"type": "object",
                  "properties": {"base_kuri": _KURI,
                                 "base_kuris": {"type": "array", "items": _KURI},
                                 "strategy": {"type": "string",
                                              "x:enum": ["three-way", "ours", "theirs", "manual"]},
                                 "base_ambiguous": {"type": "boolean"}}},
        "stats": {"type": "object",
                  "properties": {"files_changed": {"type": "integer"},
                                 "size_delta_bytes": {"type": "integer"}}},
    },
    ["tree_kuri", "parents", "generation", "author", "message", "committed_at"],
)

VCS_REF_TYPE_DOC = _type_doc(
    "vcs_ref", "VCS Ref",
    "kilai: a named pointer at a commit (heads/<name> | tags/<name>); deterministic uuid per ref "
    "path, so re-filing ADVANCES the pointer in place.",
    {
        "ref": {"type": "string", "description": "heads/<name> | tags/<name>"},
        "commit_kuri": _KURI,
        "tree_kuri": {**_KURI, "description": "peel cache — the commit is authoritative"},
        "updated_at": {"type": "string", "format": "date-time"},
    },
    ["ref", "commit_kuri"],
)

VCS_TAG_TYPE_DOC = _type_doc(
    "vcs_tag", "VCS Tag",
    "kilai: an immutable-by-rule tag; re-filing an existing tag path is REFUSED by the builder — "
    "any violation is permanently visible in the chain reflog.",
    {
        "ref": {"type": "string"},
        "object_kuri": _KURI,
        "tree_kuri": _KURI,
        "tagger": {"type": "object",
                   "properties": {"address": {"type": "string"},
                                  "tagged_at": {"type": "string", "format": "date-time"}}},
        "message": {"type": "string", "description": "present ⇒ annotated"},
    },
    ["ref", "object_kuri"],
)

VCS_MERGE_STATE_TYPE_DOC = _type_doc(
    "vcs_merge_state", "VCS Merge State",
    "kilai: a deferred merge's conflict triples as replicable data (git's index stage-1/2/3; the "
    "jj lesson) — survives reload-from-root, finishable by a different actant.",
    {
        "ours_ref": {"type": "string"},
        "base_commit_kuri": _KURI,
        "base_commit_kuris": {"type": "array", "items": _KURI},
        "ours_commit_kuri": _KURI,
        "theirs_commit_kuri": _KURI,
        "status": {"type": "string", "x:enum": ["open", "resolved", "abandoned"]},
        "created_at": {"type": "string", "format": "date-time"},
        "conflicts": {"type": "array", "items": {
            "type": "object",
            "properties": {"path": {"type": "string"}, "base_kuri": _KURI, "ours_kuri": _KURI,
                           "theirs_kuri": _KURI,
                           "resolution": {"type": "object",
                                          "properties": {"choice": {"type": "string",
                                                                    "x:enum": ["ours", "theirs", "delete", "manual"]},
                                                         "kuri": _KURI,
                                                         "ytype": {"type": "string",
                                                                   "description": "manual only: the new leaf's ytype"},
                                                         "size": {"type": "integer", "minimum": 0,
                                                                  "description": "manual only: the new leaf's logical size"}}}},
            "required": ["path"]}},
    },
    ["ours_ref", "ours_commit_kuri", "theirs_commit_kuri", "status", "created_at", "conflicts"],
)

KILAI_TYPE_DOCS = (VCS_REPO_TYPE_DOC, VCS_COMMIT_TYPE_DOC, VCS_REF_TYPE_DOC,
                   VCS_TAG_TYPE_DOC, VCS_MERGE_STATE_TYPE_DOC)


def ensure_kilai_types(book: Any, *, key: bytes, signer: Any, file_arikuri: bool = True) -> int:
    """Define the five kilai types in the book's `/.ytypes/` namespace (idempotent — the
    `_ensure_project_state_type` pattern). Returns how many were newly defined. `file_arikuri=False`
    keeps the whole act chain-free (the anchored `vcs_init` path: the sealed `.ytype` kuris ride the
    caller's ONE op commit instead)."""
    defined = 0
    for doc in KILAI_TYPE_DOCS:
        try:
            book.resolve(local_type_path(doc["name"]))
        except NotInTree:
            define_local_type(book, doc, key=key, signer=signer, file_arikuri=file_arikuri)
            defined += 1
    return defined


# --- builders (pure: validate strictly, return the dict; the porcelain grafts) --------


def _envelope(ytype: str, ytype_label: str, name: str, label: str, description: str, uuid: str) -> dict:
    return {"ytype": ytype, "ytype_label": ytype_label, "name": name, "label": label,
            "description": description, "uuid": uuid, "graph": []}


def _validated(yobj: dict, load) -> dict:
    validate_yobj(yobj, strict=True, require_schema=True, load=load)
    return yobj


def build_repo_meta(book_uuid: str, *, load, default_branch: str = "main",
                    protected_branches: tuple = ("main",),
                    materialize: Optional[Any] = None) -> dict:
    """`materialize` OMITTED (None) keeps the v1 behavior — every branch projects into
    `/worktrees/`; a list (even empty) is the AUTHORITATIVE allowlist of projected branches,
    the default branch always implied."""
    if not BRANCH_NAME_RE.match(default_branch):
        raise ValueError(f"invalid branch name {default_branch!r}")
    yobj = _envelope(VCS_REPO_YTYPE, "VCS Repo", "repo", "kilai repo",
                     f"kilai repo (default branch: {default_branch}).",
                     str(uuid5(KILAI_NS, f"{book_uuid}:repo")))
    yobj.update({"protocol_version": PROTOCOL_VERSION, "default_branch": default_branch,
                 "protected_branches": list(protected_branches)})
    if materialize is not None:                # absent = all materialized; [] = default only
        for name in materialize:
            if not BRANCH_NAME_RE.match(name):
                raise ValueError(f"invalid branch name {name!r} in materialize")
        yobj["materialize"] = sorted(set(materialize))
    return _validated(yobj, load)


def build_vcs_merge_state(book_uuid: str, *, load, ours_ref: str, ours_commit_kuri: str,
                          theirs_commit_kuri: str, status: str, created_at: str,
                          conflicts: list, base_commit_kuri: Optional[str] = None,
                          base_commit_kuris: Optional[list] = None) -> dict:
    """A deferred merge's replicable state. The uuid is deterministic per
    (ours, theirs) commit pair, so resolving/finishing RE-FILES the state in place at its
    sharded path. `conflicts` entries: {path, base_kuri?, ours_kuri?, theirs_kuri?,
    resolution?: {choice, kuri?, ytype?, size?}} — absent sides omitted, never null."""
    if status not in MERGE_STATUSES:
        raise ValueError(f"invalid merge-state status {status!r}")
    for entry in conflicts:
        if not entry.get("path"):
            raise ValueError("conflict entry has no path")
        resolution = entry.get("resolution")
        if resolution is not None:
            choice = resolution.get("choice")
            if choice not in RESOLUTION_CHOICES:
                raise ValueError(f"invalid resolution choice {choice!r} for {entry['path']!r}")
            if choice == "manual" and not resolution.get("kuri"):
                raise ValueError(f"manual resolution for {entry['path']!r} requires a kuri")
            if choice != "manual" and "kuri" in resolution:
                raise ValueError(f"{choice!r} resolution for {entry['path']!r} carries no kuri")
    uuid = uuid5(KILAI_NS, f"{book_uuid}:merge:{ours_commit_kuri}:{theirs_commit_kuri}")
    yobj = _envelope(VCS_MERGE_STATE_YTYPE, "VCS Merge State", f"merge_{uuid.hex[:12]}",
                     f"merge into {ours_ref}",
                     f"kilai deferred merge into {ours_ref} ({status}).", str(uuid))
    yobj.update({"ours_ref": ours_ref, "ours_commit_kuri": ours_commit_kuri,
                 "theirs_commit_kuri": theirs_commit_kuri, "status": status,
                 "created_at": created_at, "conflicts": list(conflicts)})
    if base_commit_kuri is not None:           # absent optionals are OMITTED, never null
        yobj["base_commit_kuri"] = base_commit_kuri
    if base_commit_kuris is not None:
        yobj["base_commit_kuris"] = list(base_commit_kuris)
    return _validated(yobj, load)


# The base type's required `graph[]` fields: exactly what a commit's edge states, no more and no less.
_EDGE_FIELDS = ("predicate", "ytype", "ytype_label", "yobj", "yobj_label")


def commit_link(predicate: str, target: str, *, ytype: str = DEFAULT_LEAF_YTYPE,
                ytype_label: str = "Document", yobj_label: Optional[str] = None) -> dict:
    """One `graph[]` edge for a commit, in the base type's shape. `target` is stated as given (a content
    address pins one version; a lookup path does not). The default type is the one a file in a worktree is
    filed under; the label defaults to the target's last segment. Checked by `check_commit_graph`."""
    if yobj_label is None and isinstance(target, str):
        yobj_label = target.rstrip("/").rsplit("/", 1)[-1].removesuffix(".yobj")
    return {"predicate": predicate, "ytype": ytype, "ytype_label": ytype_label,
            "yobj": target, "yobj_label": yobj_label}


def check_commit_graph(graph: Optional[list]) -> list:
    """`graph` as a commit will record it (copied, order kept), or a refusal: `YObjValidationError` for a
    malformed edge, `UnknownPredicate` for one outside the closed vocabulary (both `ValueError`s).

    Stricter than the base schema alone, because a commit is immutable: an empty or additional edge field is
    refused, and the shape is checked even where `jsonschema` is not installed. That includes the base
    type's optional `valid_from` / `valid_until`: no commit link needs a validity window, and accepting one
    would mean checking its dates. None and [] are the same."""
    if graph is None:
        return []
    if not isinstance(graph, (list, tuple)):
        raise YObjValidationError(f"commit graph must be a list of edges, not {type(graph).__name__}")
    edges: list = []
    for i, edge in enumerate(graph):
        if not isinstance(edge, Mapping):
            raise YObjValidationError(f"commit graph[{i}] must be a mapping, not {type(edge).__name__}")
        unknown = [k for k in edge if k not in _EDGE_FIELDS]
        if unknown:
            raise YObjValidationError(f"commit graph[{i}] has field(s) a commit link does not take: {unknown}")
        for name in _EDGE_FIELDS:
            value = edge.get(name)
            if not isinstance(value, str) or not value.strip():
                raise YObjValidationError(f"commit graph[{i}] needs a non-empty string {name!r}, got {value!r}")
        edges.append(dict(edge))
    validate_graph_predicates({"graph": edges})
    return edges


def build_vcs_commit(book_uuid: str, *, load, tree_kuri: str, parents: list, generation: int,
                     author: dict, message: str, committed_at: str,
                     merge: Optional[dict] = None, stats: Optional[dict] = None,
                     graph: Optional[list] = None) -> dict:
    """A commit record. `graph` is its outgoing links (see `commit_link`), e.g. `intent:achieves` the plan
    it carries out and `rel:references` its build record.

    LINKS ARE PUBLIC TO THE STORE: a commit is filed unencrypted, so every edge (predicate, target and
    label) is readable WITHOUT the book key, as the message and author already are. Do not put in a link
    what the book is sealed to keep, including the hash of a plaintext that could be guessed.

    The uuid seed does not include `graph` (nor the message): commits differing only in links share a uuid
    and differ in content address, which is the commit's identity. Without links the record is
    byte-for-byte what it was before `graph` existed. A link is a statement, not a dependency: clone, push
    and replication carry the record but do not fetch what it points at."""
    links = check_commit_graph(graph)
    if "address" not in author or "authored_at" not in author:   # the uuid seed needs both — fail
        raise YObjValidationError("vcs_commit author requires address + authored_at")  # as validation
    uuid = uuid5(KILAI_NS, f"{book_uuid}:vcs:{author['address']}:{author['authored_at']}:{tree_kuri}")
    yobj = _envelope(VCS_COMMIT_YTYPE, "VCS Commit", f"c_{uuid.hex[:12]}",
                     f"commit {uuid.hex[:12]}", message.splitlines()[0] if message else "commit",
                     str(uuid))
    yobj.update({"tree_kuri": tree_kuri, "parents": list(parents), "generation": int(generation),
                 "author": dict(author), "message": message, "committed_at": committed_at})
    if merge is not None:                      # absent optionals are OMITTED, never null
        yobj["merge"] = merge
    if stats is not None:
        yobj["stats"] = stats
    if links:
        yobj["graph"] = links
    return _validated(yobj, load)


def build_vcs_ref(book_uuid: str, *, load, ref: str, commit_kuri: str,
                  tree_kuri: Optional[str] = None, updated_at: Optional[str] = None) -> dict:
    kind, _, name = ref.partition("/")
    if kind not in ("heads", "tags") or not BRANCH_NAME_RE.match(name):
        raise ValueError(f"invalid ref {ref!r} (heads/<name> | tags/<name>, no slashes in the name)")
    yobj = _envelope(VCS_REF_YTYPE, "VCS Ref", f"ref_{kind}_{name.replace('.', '_')}",
                     ref, f"kilai ref {ref}.", str(uuid5(KILAI_NS, f"{book_uuid}:ref:{ref}")))
    yobj.update({"ref": ref, "commit_kuri": commit_kuri})
    if tree_kuri is not None:
        yobj["tree_kuri"] = tree_kuri
    if updated_at is not None:
        yobj["updated_at"] = updated_at
    return _validated(yobj, load)


def build_vcs_tag(book_uuid: str, *, load, name: str, object_kuri: str,
                  tree_kuri: Optional[str] = None, tagger: Optional[dict] = None,
                  message: Optional[str] = None) -> dict:
    if not BRANCH_NAME_RE.match(name):
        raise ValueError(f"invalid tag name {name!r}")
    yobj = _envelope(VCS_TAG_YTYPE, "VCS Tag", f"tag_{name.replace('.', '_')}", f"tags/{name}",
                     f"kilai tag {name}.", str(uuid5(KILAI_NS, f"{book_uuid}:tag:{name}")))
    yobj.update({"ref": f"tags/{name}", "object_kuri": object_kuri})
    if tree_kuri is not None:
        yobj["tree_kuri"] = tree_kuri
    if tagger is not None:
        yobj["tagger"] = tagger
    if message is not None:
        yobj["message"] = message
    return _validated(yobj, load)


# --- reserved lookup paths -------------------------------------------------------------


def head_path(branch: str) -> str:
    return f"{REFS_HEADS_PREFIX}{branch}.yobj"


def tag_path(name: str) -> str:
    """Tags append forever ⇒ hash-prefix sharded from day one (aa = blake3(name)[:2])."""
    import blake3  # lazy: keep the dep off non-hashing import paths

    return f"{REFS_TAGS_PREFIX}{blake3.blake3(name.encode('utf-8')).hexdigest()[:2]}/{name}.yobj"


def commit_path(commit_kuri: str) -> str:
    """A commit leaf's lookup path — 2+2 sharded on its own kuri digest, so kuri→path is O(1)."""
    digest = commit_kuri.split("://", 1)[1]
    return f"{COMMITS_PREFIX}{digest[:2]}/{digest[2:4]}/{digest}.yobj"


def merge_state_path(uuid_hex: str) -> str:
    """A merge state's lookup path — sharded on its own uuid (aa = first 2 hex), spec §4.5."""
    return f"{MERGES_PREFIX}{uuid_hex[:2]}/{uuid_hex}.yobj"


def worktree_prefix(branch: str) -> str:
    return f"{WORKTREES_PREFIX}{branch}/"


def branch_projection_key(book_uuid: str, branch: str) -> str:
    """The per-branch lookup-path projection key: the branch's vtree projected
    into the SAME index `Repository` as a pseudo-book `<book>@<branch>` — branch-relative paths,
    root = the branch tip's `tree_kuri`. `@` appears in neither a book uuid nor a branch name
    (`BRANCH_NAME_RE`), so these keys never collide with real books."""
    return f"{book_uuid}@{branch}"


# ---------------------------------------------------------------- the worktree's own state + lineage
#
# A worktree's ORIGIN identity, its two BASES, and the persisted shape of `kilai.json` live HERE — in
# kilai's dependency-free types module — rather than in `content.kilai`, because the B6 freshness reader
# (`content.commit_tracking`, driven by `ops/track-commits.py`) must be able to ask a worktree where it
# stands on a KEYLESS ops box with no `cryptography` installed. `content.kilai` re-exports every name, so
# the public interface is still `content.kilai.read_worktree_lineage(dep_dir) -> Lineage`.

# The bound on `KilaiOrigin.observed_roots`. Generous on purpose: the list grows one entry per origin root
# OBSERVED (a moved fetch, a landed push) in a throwaway worktree, so the cap is a safety limit rather than
# a routine operation. See `KilaiOrigin._prune_observed_roots` for why dropping the oldest entries cannot
# produce an unsafe verdict, and why the base and everything after it are never dropped.
OBSERVED_ROOTS_LIMIT = 256

@dataclass
class KilaiOrigin:
    """The immutable identity of the book this worktree was cloned from, plus TWO different bases that are
    routinely confused and must not be:

    `known_root` — the **CAS base**: the last origin root this worktree has *observed*, i.e. what a push
        pins its compare-and-swap to. It advances on `fetch()` WITHOUT the local tree moving, and it is set
        to the LOCAL root after a landed push. It is therefore **NOT** an ancestry base, and reading it as
        one inverts ahead/behind (post-fetch it sits ahead of the local tree; post-push it sits ahead of a
        lagging index). Nothing outside push/fetch should treat it as lineage.

    `tree_base_root` — the **LINEAGE base**: the origin root the LOCAL TREE is known to descend from. It
        advances ONLY when the local tree actually moves onto an origin root — at clone, when a reconcile
        merges origin's tip INTO our branch, and when a push lands. A fetch does not move it, because a
        fetch does not move the tree.

    `observed_roots` — the ORDERED list of origin roots this worktree has observed (clone, every fetch,
        every landed push), oldest first. A chain root sitting EARLIER in it than `tree_base_root` is a
        LAGGING observation, not an advance.

    ===================================================================================================
    WHY THIS IS TWO FIELDS AND A LIST, AND NOT ONE FIELD. Do not "simplify" it back.
    ===================================================================================================
    A ROOT KURI CARRIES NO ORDER. It is a content address — given two roots you can tell whether they
    differ, and nothing else. So a single scalar base cannot answer "who is ahead", no matter how
    correctly it is maintained, because two genuinely opposite situations produce the IDENTICAL triple:

        after a landed push, index lagging:   local=R1  base=R1  chain=R0   (truth: we are AHEAD)
        origin advanced, we hold nothing:     local=R1  base=R1  chain=R2   (truth: we are BEHIND)

    Both are `local == base` and `chain != base`. Hashes alone cannot separate them, and the two demand
    OPPOSITE recovery actions — "your work is anchored, wait for the projection" versus "fetch". Picking
    either rule makes the other case a confidently wrong instruction, which is strictly worse than an
    admitted unknown: `chain_ahead → fetch` flips the next verdict to `local_ahead → push`, which flips
    it back, and the operator loops between two lies while following the tool's own advice. That is the
    bug this design exists to make impossible, and it is a bug of INSUFFICIENT INFORMATION — no amount of
    care in maintaining one field can fix it. Only the ORDER of origin's roots can, which is the list.

    The two scalars are also genuinely distinct and cannot be collapsed into each other: `known_root` must
    track origin's LIVE root (a push that pinned its CAS to a stale root would clobber a concurrent
    writer), while `tree_base_root` must track where OUR TREE sits (a base that ran ahead of the tree is
    the post-fetch inversion above). They coincide only at clone and immediately after a landed push."""
    book_uuid: str
    channel_id: int
    chain_id: Optional[str] = None       # genesis hash (portable identity; optional locally)
    known_root: Optional[str] = None     # the CAS base (None = origin unborn when last seen)
    tree_base_root: Optional[str] = None  # the LINEAGE base — moves only when the local tree moves
    observed_roots: list = field(default_factory=list)  # ordered origin roots observed, oldest first

    def note_observed_root(self, root: Optional[str]) -> None:
        """Append an origin root to the ordered lineage (idempotent on a repeat of any root already in it —
        a re-observation does NOT reorder, because the order is the order ORIGIN took them, not the order
        we happened to look). Prunes to :data:`OBSERVED_ROOTS_LIMIT`."""
        if root and root not in self.observed_roots:
            self.observed_roots.append(root)
            self._prune_observed_roots()

    def _prune_observed_roots(self) -> None:
        """Bound the lineage list to :data:`OBSERVED_ROOTS_LIMIT`, keeping the NEWEST window plus the base.

        GROWTH: one entry per origin root this worktree observes — a `fetch()` that found origin moved, or a
        landed push. Not one per local commit, and re-observing a known root is free. A worktree is
        THROWAWAY by construction (delete the dir and re-clone), so in practice this is tens of entries; the
        cap exists so a long-lived worktree cannot grow `kilai.json` without limit.

        THE BASE IS NEVER DROPPED, whatever the cap says. Losing the base's own position makes it
        unorderable, and the comparison then collapses every direction verdict to `lineage_unknown` — so
        pruning the base would silently disable the whole feature rather than just blur it. Note that the
        base is very often at index 0 (clone pins it, and it does not move again until a push lands, while
        every fetch appends after it), so a policy that could only drop entries BEFORE the base would prune
        nothing in exactly the case where the list grows. Hence: keep the tail, and re-attach the base.

        WHY DROPPING THE REST IS SAFE. Pruned entries leave GAPS, and a gap is order-preserving — the
        remaining entries are still oldest-first. A chain root that has fallen into a gap is simply "not in
        observed", which is the fall-through `content.commit_tracking.compare` already handles honestly. It
        degrades PRECISION but cannot produce an unsafe instruction, because in both affected branches the
        pruned and unpruned verdicts name the SAME recovery action:
          - `local == base` (nothing unpushed): a lost ancestor falls through to CHAIN_AHEAD → "fetch" when
            nothing else survives pruning besides the base itself, or to the honest INDEX_STALE → "fetch"
            when other observed history remains (an unobserved root is then genuinely unplaceable, not just
            imprecise — see `compare`'s own docstring). Either way the named action is "fetch", which is
            correct whether the index is genuinely ahead or merely stale.
          - `local != base` (unpushed work): it falls through to DIVERGED → "reconcile (kilai push)".
            `KilaiLocal.push` merges only if origin actually moved and otherwise lands a fast-forward, so
            the command is the one LOCAL_AHEAD would have named anyway.
        The verdict never silently flips to `in_sync`, which is the one outcome that would be dangerous."""
        if len(self.observed_roots) <= OBSERVED_ROOTS_LIMIT:
            return
        keep = self.observed_roots[-OBSERVED_ROOTS_LIMIT:]
        base = self.tree_base_root
        if base and base in self.observed_roots and base not in keep:
            keep = [base, *keep[-(OBSERVED_ROOTS_LIMIT - 1):]]   # the base survives at its ordered position
        self.observed_roots[:] = keep

    def rebase_tree(self, root: Optional[str]) -> None:
        """The local tree now descends from `root`: advance the LINEAGE base and record the observation.

        Order is preserved by construction because this only ever APPENDS (`note_observed_root`) — it never
        reorders or rewrites. That matters most in the RECONCILING-MERGE case, where the base advances onto
        origin's tip: `push` has already fetched origin's moved root (so it is in the list), the merge sets
        the base to it, and the landed anchor appends the merged root AFTER it. The sequence therefore reads
        `[…, origin_tip, merged_root]` with the base at the end, and every earlier root — including
        origin's pre-merge tip — correctly compares as a lagging observation."""
        if root:
            self.tree_base_root = root
            self.note_observed_root(root)


WORKTREE_STATE_FILENAME = "kilai.json"


@dataclass(frozen=True)
class Lineage:
    """A worktree's local clock, as an INTERFACE — the answer to "where is this local tree, and what origin
    root is it descended from?" for a reader that is not kilai (the B6 commit tracker).

    This type exists so nobody re-reads `kilai.json` and re-derives lineage from `known_root`, which is the
    CAS base and not an ancestry base (see :class:`KilaiOrigin`). kilai owns the on-disk shape
    (:func:`worktree_state` writes it, :func:`lineage_from_state` reads it) so the format is never a private
    detail another tool guesses at.

    `local_root_kuri is None` means *there is no observable local tree* — say so honestly rather than
    substituting origin's root. That is the SHALLOW case: a shallow worktree has no local tree at all, so
    `KilaiLocal.root_kuri` returns ORIGIN's live root, and a reader that recorded it as "the local root"
    would compare the chain against itself and call unpushed work `in_sync`. `pending_actions` is how much
    real unpushed work such a worktree is nevertheless holding."""

    book_uuid: str
    channel_id: Optional[int] = None
    local_root_kuri: Optional[str] = None    # None = no observable local tree (shallow, or unborn)
    base_root_kuri: Optional[str] = None     # the LINEAGE base; None = kilai has none to offer
    observed_roots: tuple = ()               # ordered origin roots, oldest first
    shallow: bool = False
    pending_actions: int = 0                 # buffered-but-unpushed staged actions (shallow worktrees)

    @property
    def has_local_tree(self) -> bool:
        """True only when this worktree can state a local root of its OWN (never origin's)."""
        return bool(self.local_root_kuri)


def worktree_state(origin: "KilaiOrigin", *, shallow: bool = False,
                   local_root_kuri: Optional[str] = None, pending_actions: int = 0) -> dict:
    """The persisted worktree state — the shape of `kilai.json`, owned HERE and not by the CLI that writes
    it. `local_root_kuri` must be the tree's OWN root or None; callers should use :func:`state_of` rather
    than deciding that themselves."""
    return {
        "book_uuid": origin.book_uuid,
        "channel_id": origin.channel_id,
        "chain_id": origin.chain_id,
        "known_root": origin.known_root,            # the CAS base (push pins to it) — NOT lineage
        "tree_base_root": origin.tree_base_root,    # the LINEAGE base
        "observed_roots": list(origin.observed_roots),
        "shallow": bool(shallow),
        "local_root_kuri": local_root_kuri,
        "pending_actions": int(pending_actions),
    }


def commit_summary_from_message(message: Optional[str]) -> Optional[dict]:
    """A git-style commit message → the signed commit yObj's `summary`, or None for nothing to say.

    `subject\n\nbody` is the convention every contributor already types, and `summary` is
    `{"title", "body"}`, so the mapping is: first line is the title, everything after the first blank line
    is the body. A one-line message yields a title and no body. Whitespace-only is None rather than an
    empty title, because a commit that records `title: ""` is worse than one that records nothing.

    Pure and dependency-free ON PURPOSE: this is the half worth testing, and the module it lives in is
    importable on a keyless ops box.
    """
    if message is None:
        return None
    text = str(message).strip()
    if not text:
        return None
    head, _, rest = text.partition("\n\n")
    title = " ".join(head.split())          # a wrapped subject line is still one subject
    body = rest.strip()
    return {"title": title, "body": body} if body else {"title": title}


def state_of(kl: Any) -> dict:
    """The persisted state of a LIVE worktree — derives `local_root_kuri`/`pending_actions` correctly,
    including refusing to publish origin's root as a shallow worktree's local root.

    `kl` is a `content.kilai.KilaiLocal`, taken as a duck-typed seam (`.lineage()`/`.origin`/`.shallow`)
    rather than an import: `KilaiLocal` lives in the module that depends on `cryptography`, and this module
    is deliberately dependency-free so the freshness reader works on a keyless ops box."""
    lin = kl.lineage()
    return worktree_state(kl.origin, shallow=kl.shallow, local_root_kuri=lin.local_root_kuri,
                          pending_actions=lin.pending_actions)


def origin_from_state(state: Mapping) -> "KilaiOrigin":
    """Rebuild a :class:`KilaiOrigin` from persisted state, tolerating a state written before the lineage
    fields existed (they come back as None/empty — which makes lineage HONESTLY unknown, not guessed)."""
    roots = state.get("observed_roots")
    return KilaiOrigin(state["book_uuid"], int(state["channel_id"]), state.get("chain_id"),
                       state.get("known_root"), state.get("tree_base_root"),
                       [r for r in roots if isinstance(r, str) and r] if isinstance(roots, list) else [])


def lineage_from_state(state: Mapping) -> Optional["Lineage"]:
    """The :class:`Lineage` a persisted worktree state describes, or None when it describes no worktree.

    A state written by an OLDER kilai has no `tree_base_root`/`observed_roots`; it comes back with
    `base_root_kuri=None`, so a consumer reports lineage UNKNOWN. It deliberately does NOT fall back to
    `known_root`: that fallback is exactly the inverted-verdict bug this interface replaces."""
    if not isinstance(state, Mapping) or not state.get("book_uuid"):
        return None
    shallow = bool(state.get("shallow"))
    local_root = state.get("local_root_kuri")
    if not isinstance(local_root, str) or not local_root:
        local_root = None
    channel = state.get("channel_id")
    roots = state.get("observed_roots")
    base = state.get("tree_base_root")
    return Lineage(
        book_uuid=str(state["book_uuid"]),
        channel_id=int(channel) if isinstance(channel, (int, str)) and str(channel).isdigit() else None,
        # SHALLOW never claims a local root: it has no local tree, so any root it could name is origin's.
        local_root_kuri=None if shallow else local_root,
        base_root_kuri=base if isinstance(base, str) and base else None,
        observed_roots=tuple(r for r in roots if isinstance(r, str) and r) if isinstance(roots, list) else (),
        shallow=shallow,
        pending_actions=int(state.get("pending_actions") or 0),
    )


def read_worktree_state(dep_dir: "str | Path") -> Optional[dict]:
    """`<dep_dir>/kilai.json`, or None when there is no worktree there / it is unreadable."""
    try:
        state = json.loads((Path(dep_dir) / WORKTREE_STATE_FILENAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return state if isinstance(state, dict) and state.get("book_uuid") else None


def read_worktree_lineage(dep_dir: "str | Path") -> Optional["Lineage"]:
    """THE interface for "what does the worktree at `dep_dir` say about its own lineage?" — one call, no
    stack, no chain, no network. Returns None when `dep_dir` holds no worktree."""
    state = read_worktree_state(dep_dir)
    return None if state is None else lineage_from_state(state)
