"""The closed edge-predicate vocabulary (yettagam 4.1.0 `base.graph[].predicate`) + the write-path gate.

Edges in a content-addressed yObj are embedded directional pointers whose predicate comes from a CLOSED,
validator-enforced enum. This is the highest-leverage invariant in the model:
because the yObj is immutable, a typo'd predicate (`custody:storedOnn`, or the dead free-text `stored_on`)
that slipped past validation would corrupt it forever. So the predicate set is pinned here and checked on
the write-path BEFORE sealing.

The enum is EMBEDDED, not loaded from a schema file: production nodes carry no yettagam checkout, and the
set is frozen at 4.1.0 (it only grows via a widening YIP; YIP-0037 added `rel:depicts` in 4.1.0).
`tests/test_predicates.py` carries a drift guard that asserts this embedded set equals the real `base`
schema's enum whenever a checkout is present, so the two can never silently diverge. This mirrors `physical/locator.py`, which already keeps the four
custody predicates as code constants.
"""
from __future__ import annotations

# The two-tier vocabulary: infra `custody:`/`identity:` predicates are the
# closed custody/relational set the inventory authors; the content namespaces (semantic relations) round
# out the curated enum that grows via widening YIPs. All are valid `graph[].predicate` values.
_OWL = ("owl:sameAs", "owl:equivalentTo", "owl:differentFrom")
_RDFS = ("rdfs:subClassOf", "rdfs:seeAlso", "rdfs:isDefinedBy")
_SKOS = ("skos:exactMatch", "skos:closeMatch", "skos:broadMatch", "skos:narrowMatch", "skos:relatedMatch")
_CAUSE = ("cause:directCause", "cause:indirectCause", "cause:prerequisite", "cause:trigger",
          "cause:enables", "cause:prevents")
_INTENT = ("intent:aimsTo", "intent:intendedFor", "intent:achieves", "intent:facilitates",
           "intent:motivates")
_AXIOM = ("axiom:necessaryFor", "axiom:sufficientFor", "axiom:mutuallyExclusive", "axiom:derivedFrom",
          "axiom:contradicts", "axiom:implies")
_SPATIAL = ("spatial:contains", "spatial:within", "spatial:connects", "spatial:near")
_TEMPORAL = ("temporal:before", "temporal:after", "temporal:during", "temporal:versionOf",
             "temporal:hasVersion")
_PART = ("part:hasPart", "part:isPartOf", "part:hasComponent")
_REL = ("rel:references", "rel:dependsOn", "rel:influences", "rel:creates", "rel:modifies",
        "rel:addressedTo", "rel:has", "rel:issuedBy", "rel:linksTo", "rel:party", "rel:depicts")

# Infra custody/relational predicates (the inventory's closed set). `within` reuses `spatial:within`.
_CUSTODY = ("custody:sealedOn", "custody:runsOn", "custody:storedOn")
_IDENTITY = ("identity:controls", "identity:signsWith", "identity:serves", "identity:supersedes",
             "identity:replicates")

INFRA_PREDICATES = frozenset(_CUSTODY + _IDENTITY)

CLOSED_PREDICATES = frozenset(
    _OWL + _RDFS + _SKOS + _CAUSE + _INTENT + _AXIOM + _SPATIAL + _TEMPORAL + _PART + _REL
    + _CUSTODY + _IDENTITY
)


class UnknownPredicate(ValueError):
    """A `graph[]` edge used a predicate outside the closed yettagam 4.1.0 enum."""


#: The KDF context for the per-book edge-target key. Versioned: a change of scheme is a new context, never
#: a silent reinterpretation of hashes already written into sealed-forever folder entries.
EDGE_TARGET_CONTEXT = "mnem/edge-target/v1"
EDGE_TARGET_PREFIX = "hmac:"


def edge_key(content_key: bytes) -> bytes:
    """The per-book key edge targets are hashed under — DERIVED from the book's content key (blake3
    `derive_key`, domain-separated by `EDGE_TARGET_CONTEXT`, the scheme `hls_crypto` already uses), never
    the content key itself, so a hash can never be turned into an oracle against the key that seals the
    book's records."""
    import blake3
    if not content_key:
        raise ValueError("an edge target is hashed under the book's content key, and none was given")
    return blake3.blake3(bytes(content_key), derive_key_context=EDGE_TARGET_CONTEXT).digest(length=32)


def is_book_path(target: str) -> bool:
    """Is `target` a SAME-BOOK lookup path (and so normalized before hashing)? Deliberately conservative —
    a false "yes" would merge a hostname, a URI or a phrase with a path, a false "no" only leaves two
    spellings of one path unmerged. Two rules, split on the leading ``/``:

      · ABSOLUTE (starts with ``/``): a path unless it contains ``://``. Whitespace is ALLOWED — real tree
        paths carry spaces (an app files ``/uploads/sam/pictures/Garden copy.jpg.yobj``), and a leading
        ``/`` is already strong evidence of a path, so ``/My Photos/IMG 1.jpg`` and its trailing-slash /
        doubled-slash spellings go through `normalize_path` and hash equal.
      · RELATIVE (anything else): a path only if it contains a ``/`` and NO whitespace, ``:`` or ``://``
        (``notes/a.yobj``). Here the ``/`` alone is weak evidence: free text like ``and/or this`` or
        ``My Photos/IMG 1.jpg`` must not be silently re-spelt as ``/and/or this``, and ``urn:x/y`` /
        ``host:8080/p`` are not paths. So a relative spelling with a space hashes EXACTLY as stated.

    A bare word (``nas-1``, ``example.com``) is NOT a path: it has no ``/``, so it hashes exactly."""
    if not isinstance(target, str) or not target or "://" in target:
        return False
    if target.startswith("/"):
        return True
    return "/" in target and ":" not in target and not any(c.isspace() for c in target)


def edge_target_hash(content_key: bytes, target: str) -> str:
    """THE one spelling of an edge target in plaintext: ``"hmac:<hex>"`` — HMAC-SHA256 under
    `edge_key(content_key)` over the target, a SAME-BOOK path first normalized by `cascade.normalize_path`
    (see `is_book_path`: ``/notes/a.yobj``, ``/notes/a.yobj/``, ``notes/a.yobj`` and ``//notes/a.yobj`` hash
    equal) and anything else — a URI, a hostname, free text — exactly as the record states it. The IX3
    query calls this same function, so a backlink query can never split one target into spellings.

    Why a keyed hash and not the target: a folder yObj is PLAINTEXT, readable by keyless infrastructure
    (the index operator, bucket admins), while an edge's object is whatever the record says — another
    book's `mnem://` URI, a hostname (`custody:runsOn → "nas-1"`), free text. Copying it into the entry
    would publish what the sealed record keeps. Hashed, the index can still MATCH (equal targets in one
    book hash equal) while only a holder of the book key can compute what to match: writers call this to
    fill the entry, and a query client (IX3 backlinks) calls it with the path it is asking about. Two books
    hash the same target differently, so entries cannot be correlated across books."""
    import hashlib
    import hmac
    target = str(target)
    if is_book_path(target):
        from .cascade import normalize_path
        target = normalize_path(target)
    return EDGE_TARGET_PREFIX + hmac.new(edge_key(content_key), target.encode("utf-8"),
                                         hashlib.sha256).hexdigest()


def graph_edges(yobj: dict, content_key: bytes) -> list:
    """A record's `graph[]` as the plaintext folder entry states it: ``[{"predicate", "target"}]`` where
    `predicate` is the closed-vocabulary name (already public — the vocabulary is the schema) and `target`
    is `edge_target_hash` of the edge's `yobj`. EVERY edge is recorded — same-book path, other-book URI,
    hostname, free text — and none is readable without the book key.

    Sorted by ``(predicate, target)`` and deduplicated, so two records with the same edges in a different
    order give the same folder bytes. An edge that is not a mapping, or lacks a string predicate or object,
    is skipped (the validation gate requires both; this never invents one). `[]` for a record with none."""
    out: set = set()
    for edge in yobj.get("graph", []) or []:
        if not isinstance(edge, dict):
            continue
        predicate, obj = edge.get("predicate"), edge.get("yobj")
        if isinstance(predicate, str) and isinstance(obj, str) and predicate and obj:
            out.add((predicate, edge_target_hash(content_key, obj)))
    return [{"predicate": p, "target": t} for p, t in sorted(out)]


def validate_graph_predicates(yobj: dict) -> None:
    """Reject any `graph[]` edge whose `predicate` is outside the closed enum. A yObj with no edges is
    fine. Raises `UnknownPredicate` (a `ValueError`) naming the offender — call this on the write-path
    BEFORE sealing, so a bad predicate never enters an immutable, content-addressed yObj."""
    for edge in yobj.get("graph", []) or []:
        predicate = edge.get("predicate")
        if predicate not in CLOSED_PREDICATES:
            raise UnknownPredicate(
                f"edge predicate {predicate!r} is not in the closed yettagam 4.1.0 vocabulary "
                f"({len(CLOSED_PREDICATES)} predicates); a typo or free-text predicate would corrupt an "
                f"immutable yObj")
