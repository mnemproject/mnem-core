"""The commit yObj — the changelog of one write (the reference mnem app's cascade commit, adapted for the archivist).

Each write to a book produces a commit: a content-addressed `/ytypes/base/` yObj recording the root
transition (`from_root_kuri` → `root_kuri`), the document deltas (added/modified/removed leaves), the
changed folder kuris, and a link to the previous commit (`previous_commit_kuri`) — so commits form an
auditable chain. Hashed via canonical JSON (like every yObj); its kuri is the `commit_kuri` the actant
passes to `channel_custodian_metadata_updated`, alongside the `from→to` root transition, while holding
the channel's commit-thread lock.
"""
from __future__ import annotations

from typing import Optional, Sequence
from uuid import UUID, uuid5

from .tree import canonical_json, yobj_kuri  # noqa: F401 (canonical_json re-exported for callers)

COMMIT_YTYPE = "/ytypes/commit/"  # the published commit type — carries the changelog fields as schema

# the reference mnem app's commit-uuid namespace — shared so a commit's uuid is a deterministic function of (book, seq),
# byte-for-byte reproducible (NOT random), the same scheme the reference mnem app's `_write_commit` uses.
_COMMIT_UUID_NAMESPACE = UUID("c0117e91-2a3b-4c5d-8e6f-0a1b2c3d4e5f")


def commit_uuid(book: str, seq: int) -> str:
    """The deterministic `uuid` `build_commit` gives commit `seq` of `book` — so a reader holding a signed
    commit can tell WHICH book it was written to (the uuid sits inside the signed bytes)."""
    return str(uuid5(_COMMIT_UUID_NAMESPACE, f"{book}:commit:{int(seq)}"))


def build_commit(*, seq: int, from_root: Optional[str], to_root: str,
                 previous_commit_kuri: Optional[str], documents: Sequence[dict],
                 changed: Sequence[dict], committed_at: str, book: str = "book",
                 size_bytes: int = 0, size_delta_bytes: int = 0,
                 actions_count: Optional[int] = None, signer: object = None,
                 summary: Optional[str] = None, policy: Optional[dict] = None,
                 audit: Optional[dict] = None) -> dict:
    """Build the changelog yObj for one write.

    `summary` (optional, yType 2.2.0 / YIP-0019): the COMMITTER's git-style account of what this
    custodian-metadata update does. A plain string becomes `{"title": <str>}`; a dict passes
    through as the `summary` object — `title` (required within it, git's subject line), `body`
    (optional motivation/what+why), `refs` (optional: what the commit acts on — `request:<uuid>`
    for request-book asks first, so a fulfilment CITES its ask and the governance audit trail
    closes object-to-object). The title also becomes the yObj `description` (readable listings).
    Omitted → no summary object, generic boilerplate description (machine-generated commits).
    Committers SHOULD write one: the chain records WHAT changed; the summary records WHY.

    `documents`: `[{"path", "kuri", "change": added|modified|removed}, ...]` — the leaf deltas.
    `changed`:   `[{"path", "kuri", "previous_kuri"}, ...]` — folders whose kuri moved (the cascade walk).
    `committed_at`: an ISO-8601 timestamp (passed in, so this stays pure/deterministic).
    `book`: the book identifier — namespaces the deterministic `uuid` (`{book}:commit:{seq}`).
    `actions_count` (optional): how many recorded actions produced this transition (the action-log
    anchor sets it; a closure-driven write omits it).
    `signer` (optional): when it can sign (an sr25519 keypair — `.ss58_address` + `.sign`), the
    commit carries `signer` + `signature` AT ITS TOP LEVEL (hex over the canonical JSON of the commit
    WITHOUT the signature field), so history is attributable object-by-object with no database. NOT
    inside `summary` — that object holds `title`/`body`/`refs` only, and this sentence said "the summary
    carries" for long enough to send a reader (and `path_history`, until it was corrected) looking in
    the wrong place. A signer without
    the surface (test fakes, drained writes signed elsewhere) simply yields an unsigned summary.

    `audit` (optional): the codebook COMPLIANCE RECORD (`content.shard_audit.build_report(...)`) for this
    write — the sharding + write-mechanism verdict over the commit's changed leaf paths. Placed at
    `summary.audit`, so it rides INSIDE the signed summary (the signature attests the audit). Passing an
    audit with no `summary` synthesizes a minimal summary (the boilerplate title) to hold it — the schema
    requires a `title` within `summary`. Omitted ⇒ no `summary.audit` (existing commits unaffected).

    `policy` (optional, yType 2.3.0 / YIP-0020): the per-commit POLICY STAMP —
    `{"granularity", "checkpoint_n", "write_model"}`, the channel commit policy this commit is
    built under (build via `content.commit_policy.policy_stamp`). Audit authority for history:
    a verifier — including an offline clone with no chain access — reads which rules governed
    each commit off the commit itself, no policy-thread replay. Attached BEFORE signing, so a
    signed commit attests its own stamp. Omitted → no stamp (legacy/machine paths).

    The yObj is `/ytypes/commit/` (the published commit type, v2.1.0 adds the three optional §6
    fields), so it is **strictly validated** at construction — the same gate every book's structure
    runs (closed predicates + the bundled schema + a closed top level), since a malformed commit
    corrupts the auditable chain for the whole book. The nullable links
    (`previous_commit_kuri`/`from_root_kuri`) are OMITTED on the first commit rather than set
    to null (the schema types them as string; an absent optional is valid, a null is not). Same uuid scheme
    as the reference mnem app."""
    commit = {
        "ytype": COMMIT_YTYPE,
        "ytype_label": "Commit",
        "name": f"commit_{seq}",
        "label": f"book commit {seq}",
        "description": "",   # set below: the summary title when present, else the boilerplate
        "uuid": commit_uuid(book, seq),
        "root_kuri": to_root,
        "seq": int(seq),
        # drop None-valued item keys — the schema types e.g. `previous_kuri` as string ("omitted if newly
        # created"), so a null would fail; an absent optional is valid.
        "changed": [{k: v for k, v in dict(c).items() if v is not None} for c in changed],
        "documents": [{k: v for k, v in dict(d).items() if v is not None} for d in documents],
        "size_bytes": int(size_bytes),
        "size_delta_bytes": int(size_delta_bytes),
        "committed_at": committed_at,
    }
    boilerplate = f"Root transition + document deltas for commit {seq}."
    if summary or audit is not None:            # YIP-0019 message object and/or the audit compliance record
        if isinstance(summary, str):
            summary_obj = {"title": str(summary)}
        elif summary:
            summary_obj = dict(summary)         # passed through UNCHANGED (the strict gate validates title)
        else:
            summary_obj = {"title": boilerplate}  # synthesized ONLY to carry the audit (no summary given)
        if audit is not None:                   # the audit rides inside the signed summary
            summary_obj["audit"] = dict(audit)
        commit["summary"] = summary_obj
        commit["description"] = summary_obj.get("title") or boilerplate
    else:
        commit["description"] = boilerplate
    if previous_commit_kuri is not None:        # omit (not null) when absent — the first commit has neither
        commit["previous_commit_kuri"] = previous_commit_kuri
    if from_root:
        commit["from_root_kuri"] = from_root
    if actions_count is not None:
        commit["actions_count"] = int(actions_count)
    if policy:                                  # YIP-0020: the policy stamp — signed with the rest
        commit["policy"] = dict(policy)
    # Stamp (content.schema.validate_yobj mutates in `ytype_version`/`ytype_uri`, base 4.0.0 / YIP-0026)
    # + validate BEFORE signing — signer/signature are optional fields the schema permits absent, so
    # validating here is safe, and it means the signature is computed over the TRUE final canonical form.
    # Stamping AFTER signing would silently change the signed bytes and break `verify_commit_signature`.
    from .schema import validate_yobj           # local import: keep commit.py free of a hard schema dep at load
    validate_yobj(commit, strict=True, require_schema=True)
    address = getattr(signer, "ss58_address", None)
    sign = getattr(signer, "sign", None)
    if address and callable(sign):              # sign over the canonical bytes, signature-field-absent
        commit["signer"] = str(address)
        sig = sign(canonical_json(commit).encode("utf-8"))
        commit["signature"] = sig.hex() if isinstance(sig, (bytes, bytearray)) else str(sig)
    return commit


def verify_commit_signature(commit: dict, verify: "callable") -> Optional[bool]:
    """Check a commit's top-level `signature` with an injected `verify(address, message_bytes,
    signature_hex) -> bool` (e.g. the index runtime's sr25519 verifier). The signed message is the
    canonical JSON of the commit WITHOUT its `signature` field. None when the commit is unsigned."""
    if "signature" not in commit or "signer" not in commit:
        return None
    unsigned = {k: v for k, v in commit.items() if k != "signature"}
    return bool(verify(commit["signer"], canonical_json(unsigned).encode("utf-8"),
                       commit["signature"]))


def commit_kuri(commit: dict) -> str:
    """The content address of a commit yObj — `blake3://`<canonical-JSON hash> (same as any yObj)."""
    return yobj_kuri(commit)


def head_summary(commit: dict, *, kuri: Optional[str] = None) -> dict:
    """The O(1) HEAD-of-book summary read straight off a book's HEAD commit yObj — the whole-book
    version + counts a self-discovery `whoami` reports per book WITHOUT walking the content tree.

    `{commit_kuri, seq, size_bytes, size_delta_bytes, root_kuri}` — every field is a scalar already
    recorded on `commit.ytype` (v2.3.0): `root_kuri` is the whole-book version this commit landed,
    `size_bytes` the book's cumulative sealed size AT this commit, `size_delta_bytes` the bytes this
    one write added/removed, `seq` its ordinal. `kuri` is the commit's OWN content address (the caller
    usually already holds it — the head pointer it read the yObj by); pass it to avoid re-hashing, else
    it is recomputed via `commit_kuri`. Pure — the caller (e.g. the index `/books/{uuid}/head` route)
    supplies the head commit yObj; how the head was located (the serving-head projection, or
    `commit_root.stable_commit_head`) is the caller's concern, not this reader's."""
    return {
        "commit_kuri": kuri or commit_kuri(commit),
        "seq": int(commit["seq"]),
        "size_bytes": int(commit.get("size_bytes", 0)),
        "size_delta_bytes": int(commit.get("size_delta_bytes", 0)),
        "root_kuri": commit["root_kuri"],
    }


def walk_commit_chain(store, head_kuri: str):
    """Follow the commit chain backward from `head_kuri` (the channel's latest commit) via each commit's
    `previous_commit_kuri`, to the first commit (whose `previous_commit_kuri` is None). Yields
    `(kuri, commit)` newest → oldest, reading each commit yObj from the content store. A new actant can
    thus take the channel's commit head and replay the whole history. Raises on a cycle."""
    import json

    seen: set = set()
    kuri = head_kuri
    while kuri:
        if kuri in seen:
            raise ValueError(f"commit-chain cycle at {kuri}")
        seen.add(kuri)
        commit = json.loads(bytes(store.get(kuri)).decode("utf-8"))
        yield kuri, commit
        kuri = commit.get("previous_commit_kuri")


# --- ONE leaf's history across the commit chain ----------------

#: Commits walked by `path_history` before it stops. A book's chain is unbounded and a caller asking for
#: one leaf's versions must not pay for the whole history: 5000 is far past any real audit view and still
#: a bound. `commits_walked`/`exhausted` in the result say whether it was hit.
MAX_HISTORY_COMMITS = 5000


def path_history(store, head_commit_kuri: str, path: str, *, limit: Optional[int] = None,
                 max_commits: int = MAX_HISTORY_COMMITS) -> dict:
    """Every recorded version of ONE leaf, newest first — the audit trail of a single path.

    Walks the commit chain from `head_commit_kuri` (`walk_commit_chain`) and picks each commit's
    `documents[]` row for `path`. Returns::

        {"path", "versions": [{commit_kuri, seq, kuri, change, committed_at, signer, title}, ...],
         "commits_walked", "commits_recording_documents", "exhausted"}

    PURE apart from `store.get` — no chain access, no keys. Every field it reports comes off the commit
    yObjs themselves, which are cleartext, so a leaf's history is readable by anyone who can read the
    book's structure even if they cannot unseal the leaf. That is the property that makes it usable for
    reviewing a contribution to a book you hold no content key for.

    `signer` and `title` come from the commit's `summary` (the signed object — `build_commit` signs over
    the canonical commit without the signature, so an attributed row is attributable *per commit*, with
    no database). A commit with no summary yields `None` for both rather than a guess.

    WHY THE TWO COUNTS, AND NOT JUST THE VERSIONS. A path absent from a commit's `documents[]` can mean
    two different things — the leaf did not change in that commit, or that commit recorded no leaf rows
    at all (a closure-driven write, or a caller that passed `documents=()`). Those are "unchanged" and
    "unknown", and a history that renders them identically invites a reader to conclude a file sat still
    through a stretch where nothing was being recorded about it. So the result reports how many commits
    were walked and how many of them recorded any `documents` — the caller can say "3 versions across 40
    commits, all 40 recording leaf rows" or "…, only 12 recording leaf rows", and mean it.

    `exhausted` means HISTORY REMAINS BEHIND THE ANSWER, on either path — so a truncated history is
    never mistaken for a complete one: the OLDEST versions are the ones missing, and a reader who
    assumes otherwise concludes the file was created later than it was. A `limit` call can therefore
    return True as well (commits remain even though the caller's version budget ran out), which is worth
    knowing before treating the flag as "max_commits was hit".

    The two are NOT unified on purpose, and a future reader should not tidy them together: the
    `max_commits` flag is PROVEN — the next commit was actually fetched, so it is reachable in this
    store — while the `limit` flag is INFERRED from a `previous_commit_kuri` that could dangle. Same
    word, one fact and one inference, and collapsing them would quietly weaken the bound.

    `limit` caps the VERSIONS returned (not the commits walked) — the newest `limit` of them. It also
    stops the walk, so `commits_walked`/`commits_recording_documents` then describe only the prefix that
    was read: the two-count distinction above still holds, but over that prefix rather than the whole
    history. A caller that wants the counts to mean something about the book must not pass `limit`.

    WHICH HEAD TO PASS, because two plausible ones give silently wrong answers:
      * `stable_commit_head` — correct. The book-level commit chain, which is what `documents[]` lives on.
      * a RAW `channel_commit_head` can be a split INTERMEDIATE (`commit_root.py` documents this): a
        side link carrying only a slice of the newest write. Pointed there, this walks that slice and
        reports `exhausted: False`, i.e. a confident partial history.
      * a `vcs_commit` head (a kilai commit kuri) is a DIFFERENT yType — no `documents[]`, no
        `previous_commit_kuri` — so this returns an empty history rather than an error. A kilai merge
        lands as ONE book-level commit carrying the whole base→ours diff, so the book chain is where a
        leaf's versions are; the DAG's `parents[]` are not walked and do not need to be.
    """
    from .cascade import normalize_path

    # GUARD FIRST. `normalize_path(path)` used to run above this check, so `path=None` died on
    # `AttributeError: 'NoneType' has no attribute 'strip'` instead of the ValueError below — the
    # `(path or "")` here shows the None case was anticipated and simply could not be reached.
    if not (path or "").strip("/"):
        # `""` and `"/"` both normalize to `"/"`, which would then match every `documents[]` row whose
        # path is missing or empty — an answer assembled from malformed rows, presented as a history.
        raise ValueError("path_history needs a leaf path; \"\" and \"/\" name the root, which is not a leaf")
    if limit is not None and int(limit) <= 0:
        # Checked BEFORE the walk: the bound used to be tested after the append, so `limit=0` returned
        # one version — a caller asking for none got some.
        return {"path": normalize_path(path), "versions": [], "commits_walked": 0,
                "commits_recording_documents": 0, "exhausted": True}
    want = normalize_path(path)
    versions: list = []
    walked = recording = 0
    exhausted = False
    for kuri, commit in walk_commit_chain(store, head_commit_kuri):
        walked += 1
        if walked > max_commits:
            exhausted = True
            walked -= 1
            break
        docs = commit.get("documents") or ()
        if docs:
            recording += 1
        # `signer` is at the commit ROOT (`build_commit` sets `commit["signer"]`); only `title` lives
        # inside `summary`. The first version read BOTH off `summary`, so every real commit reported
        # `signer: None` — and the test helper fabricated a `summary.signer` shape the system cannot
        # produce, so two tests PINNED the bug and the mutation table's entry for it was inverted. The
        # other two readers of this field get it right: `checkpoint.py:153` and `verify_book.py:340`.
        summary = commit.get("summary") or {}
        for d in docs:
            # Compared NORMALIZED on both sides: `documents[]` rows are written with the cascade's
            # normalized path, but a caller reaching for "docs/a.txt" (no leading slash) means the same
            # leaf and would otherwise get an empty history that reads as "this file has no versions".
            if normalize_path(d.get("path") or "") != want:
                continue
            versions.append({"commit_kuri": kuri, "seq": commit.get("seq"),
                             "kuri": d.get("kuri"), "change": d.get("change"),
                             "committed_at": commit.get("committed_at"),
                             "signer": commit.get("signer"), "title": summary.get("title")})
            if limit is not None and len(versions) >= max(0, int(limit)):
                # Stop the WALK too: the versions are already newest-first, so once `limit` of them are
                # in hand nothing older can enter the answer, and walking on would be pure cost.
                #
                # `exhausted` says whether HISTORY REMAINS, not whether the limit was hit. It used to be
                # hard-coded True here, so asking for 3 versions of a 3-version leaf reported a
                # truncated history — a caller told "there is more" when there is not will go looking
                # for it. The chain link is the honest answer: more commits behind us, or none.
                return {"path": want, "versions": versions, "commits_walked": walked,
                        "commits_recording_documents": recording,
                        "exhausted": bool(commit.get("previous_commit_kuri"))}
    return {"path": want, "versions": versions, "commits_walked": walked,
            "commits_recording_documents": recording, "exhausted": exhausted}
