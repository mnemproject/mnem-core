"""A namespace DESIGN: the params of one `design_namespaces` request, its checks and its two digests.

A person designs a whole namespace tree and sends ONE request; the custodian approves exactly what was shown; the
toolbox builds it one chain write at a time. The design screen, the toolbox and the console must agree on the bytes,
so the shape and the digests live here (contract v1 with its clarifications, 2026-12-22). Vectors: `contracts/design-namespaces-v1.json`.

PURE: no I/O, no chain, no clock. What a request alone cannot show is NOT checked here and is the toolbox's to check
against the chain and the ledger: who the requester is (`/` is for the custodian only) and what their seat allows,
that a named channel exists and sits under the base, that a path exists or is free, that a namespace is empty (one
that moves must be, unless the design says `with_contents`), that a namespace is sealed, what kind of actant an
address is, and that `{path}` and `{channel}` seats are not one place.

An address is checked here in full, with its checksum and the chain's own prefix (42), rather than by
`addresses.is_ss58`, whose checksum needs an optional package and which takes other prefixes: one account would then
have several accepted spellings, and the same seat could be asked for twice.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any, Optional

from .app_registry import validate_namespace_path

DESIGN_KIND = "design_namespaces"
DESIGN_VERSION = 1
TITLE_MAX = 120
NOTE_MAX = 2000
DISPLAY_MAX = 120
CHANNEL_MAX = 2**53 - 1      # the largest whole number JavaScript reads exactly
OPS_MAX = 50
BOOK_PURPOSES = ("code", "data")
SEAT_TIERS = ("actant", "listener")
#: The founding namespaces: a design never names them or anything below them.
RESERVED_NAMESPACES = ("/system", "/directory")

_PARAM_KEYS = ("design", "base", "ops", "digest")
#: op -> (required fields, optional fields), beside `id` and `op`
OP_FIELDS: dict = {
    "make_namespace": (("path",), ("display", "sealed")),
    "make_book": (("namespace", "name", "purpose"), ()),
    "move_book": (("channel", "to"), ()),
    "move_namespace": (("channel", "to"), ("with_contents",)),
    "retire_namespace": (("channel",), ()),
    "seat": (("on", "address", "tier"), ()),
}
#: The ops that move or retire an existing channel: one design names a channel in at most one of them.
_CHANNEL_OPS = ("move_book", "move_namespace", "retire_namespace")

_NODE_KEYS = ("channel", "parent", "kind", "path", "name", "sealed")
_NODE_KINDS = ("namespace", "book")

_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
# A book's name is a link segment. The archivist's own rule, copied exactly (`custodian_toolbox.tools.governance.
# book_name_refusal`): this shape, and never all digits, which a link reads as a channel.
_BOOK_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


# The custodian approves what is SHOWN, so title, display and note hold no control, line-separator or bidirectional
# embedding, override or isolate character, and a title or display has a character `_is_visible` counts.
# Never: controls (C0, DEL, C1), the line and paragraph separators, and the bidirectional embeddings, overrides and
# isolates. The plain direction marks (U+200E, U+200F, U+061C) and the joiners (U+200C, U+200D) stay: names need them.
_HIDDEN_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
# Characters that show nothing though Unicode calls them letters or symbols: the Hangul fillers and the blank Braille cell.
_EMPTY_LOOKING = "\u115f\u1160\u2800\u3164\uffa0"
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_SS58_PREFIX = 42


# --- the digests ------------------------------------------------------------------------------------------

def _refuse_uncanonical(value: Any, where: str) -> None:
    """Refuse what JSON would coerce or two languages would write differently: a float, a key that is not a string,
    and any type JSON does not have."""
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        raise ValueError(f"{where} is a float ({value!r}); a digest covers no floats, use an integer")
    if type(value) is list:
        for i, item in enumerate(value):
            _refuse_uncanonical(item, f"{where}[{i}]")
        return
    if type(value) is dict:
        for k, item in value.items():
            if type(k) is not str:
                raise ValueError(f"{where} has a key that is not a string: {k!r}")
            _refuse_uncanonical(item, f"{where}.{k}")
        return
    raise ValueError(f"{where} is a {type(value).__name__}, which JSON does not have")


def canonical_json(value: Any) -> bytes:
    """The one byte form a digest is taken over: keys sorted by code point, no spaces, UTF-8, and in strings `\\"`,
    `\\\\`, `\\b`, `\\f`, `\\n`, `\\r`, `\\t`, then every other character outside space to `~` as `\\uXXXX` (lowercase hex, a
    surrogate pair above U+FFFF; U+007F included). Floats are refused."""
    try:
        _refuse_uncanonical(value, "value")
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    except RecursionError:
        raise ValueError("value is nested too deeply to digest") from None


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def design_digest(design: dict, base: dict, ops: list) -> str:
    """`params.digest`: the sha-256 (lowercase hex) of `{"design", "base", "ops"}`, ops in the order given. It
    checks no shape; `validate_design` does."""
    return _digest({"design": design, "base": base, "ops": ops})


def tree_digest(base_path: str, nodes: list) -> str:
    """`base.seen`: the digest of the tree a design started from, `{"v": 1, "base", "nodes"}`. `nodes` is every
    active namespace and book at or under the base that the requester's room could read, in any order (sorted by
    channel here), each exactly `{channel, parent, kind, path, name, sealed}`. Seats are not in it.

    A namespace's `path` is its own and its `name` the last segment; a book's `path` is the path of the namespace that
    holds it and its `name` its own. `parent` is the channel above even when that is outside the base. What the room
    does not know is null, never left out."""
    _check_base_path(base_path, "base")
    if not isinstance(nodes, list):
        raise ValueError("nodes must be a list")
    seen: set = set()
    for i, node in enumerate(nodes):
        where = f"nodes[{i}]"
        _check_keys(node, where, _NODE_KEYS)
        _check_channel(node["channel"], f"{where}.channel")
        if node["parent"] is not None:
            _check_channel(node["parent"], f"{where}.parent")
        if node["kind"] not in _NODE_KINDS:
            raise ValueError(f"{where}.kind must be one of {list(_NODE_KINDS)} (got {_show(node['kind'])})")
        for f in ("path", "name"):
            if node[f] is not None:
                _check_text(node[f], f"{where}.{f}")
        if node["sealed"] is not None and not isinstance(node["sealed"], bool):
            raise ValueError(f"{where}.sealed must be true, false or null")
        if node["channel"] in seen:
            raise ValueError(f"nodes names channel {node['channel']} twice")
        seen.add(node["channel"])
    return _digest({"v": 1, "base": base_path, "nodes": sorted(nodes, key=lambda n: n["channel"])})


# --- the checks -------------------------------------------------------------------------------------------

def _show(value: Any) -> str:
    """`value` for a message: itself when simple, else only its type (it may be huge)."""
    return repr(value) if value is None or isinstance(value, (str, bool, int, float)) else type(value).__name__


def _is_address(value: Any) -> bool:
    """A full ss58 address of the chain: 1 prefix byte (42), 32 key bytes, 2 checksum bytes. One spelling per key."""
    if not isinstance(value, str) or not 46 <= len(value) <= 48 or any(c not in _BASE58 for c in value):
        return False
    n = 0
    for c in value:
        n = n * 58 + _BASE58.index(c)
    if n >> 280:
        return False
    raw = n.to_bytes(35, "big")
    return raw[0] == _SS58_PREFIX and hashlib.blake2b(b"SS58PRE" + raw[:33]).digest()[:2] == raw[33:]


def _check_keys(value: Any, where: str, required: tuple, optional: tuple = ()) -> None:
    """`value` is an object with every `required` key, perhaps `optional` ones, and nothing else."""
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object with {list(required + optional)}")
    extra = sorted((k for k in value if k not in required + optional), key=repr)
    if extra:
        raise ValueError(f"{where} has unknown field(s) {extra} (allowed: {list(required + optional)})")
    missing = [k for k in required if k not in value]
    if missing:
        raise ValueError(f"{where} is missing {missing}")


def _check_text(value: Any, where: str, *, most: Optional[int] = None) -> None:
    """A string of at most `most` characters (Unicode code points)."""
    if not isinstance(value, str):
        raise ValueError(f"{where} must be a string")
    if most is not None and len(value) > most:
        raise ValueError(f"{where} is at most {most} characters (got {len(value)})")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:      # half a surrogate pair: it hashes, but no record holding it can be written
        raise ValueError(f"{where} holds a broken character (half of a surrogate pair)") from None


def _is_visible(char: str) -> bool:
    """Not whitespace (Unicode category Z*), not a control or format character (Cc, Cf), not `_EMPTY_LOOKING`. In
    JavaScript: `/[^\\p{Z}\\p{Cc}\\p{Cf}\\u115f\\u1160\\u2800\\u3164\\uffa0]/u`.

    The contract's list, no wider: a lone combining mark or variation selector counts as visible. The categories come
    from the runtime's Unicode version; so far versions differ only in rare format characters (U+13439 to U+1343F are
    newer than Python 3.11)."""
    category = unicodedata.category(char)
    return category[0] != "Z" and category not in ("Cc", "Cf") and char not in _EMPTY_LOOKING


def _check_shown(value: Any, where: str, *, most: int, note: bool = False) -> None:
    """Text the custodian reads: `_check_text`, no hidden character, at least one visible one. A `note`
    may be blank and may hold newlines (`\\n` only)."""
    _check_text(value, where, most=most)
    hidden = _HIDDEN_RE.search(value.replace("\n", "") if note else value)
    if hidden:
        raise ValueError(f"{where} holds a hidden character (U+{ord(hidden[0]):04X}): a control, line-separator or "
                         f"text-direction character")
    if not note and not any(map(_is_visible, value)):
        raise ValueError(f"{where} must not be blank: it needs at least one visible character")


def _check_channel(value: Any, where: str) -> None:
    if type(value) is not int or not 1 <= value <= CHANNEL_MAX:      # `type is`: True is not channel 1
        raise ValueError(f"{where} must be a channel number, a whole number from 1 to {CHANNEL_MAX} (got {_show(value)})")


def _check_sha256(value: Any, where: str) -> None:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{where} must be a sha-256 as 64 lowercase hex characters")


def _is_under(path: str, top: str) -> bool:
    """`path` is `top` or below it."""
    return top == "/" or path == top or path.startswith(top + "/")


def _check_namespace(path: Any, where: str) -> None:
    if not isinstance(path, str):
        raise ValueError(f"{where} must be a string starting with '/' (got {_show(path)})")
    try:
        validate_namespace_path(path)
    except ValueError as e:
        raise ValueError(f"{where}: {e}") from None
    for reserved in RESERVED_NAMESPACES:
        if _is_under(path, reserved):
            raise ValueError(f"{where} {path!r} is in {reserved}, which a design never touches")


def _check_base_path(path: Any, where: str) -> None:
    """A base is a namespace, or `/` (the custodian's own: only the custodian may ask, checked at fulfilment)."""
    if path != "/":
        _check_namespace(path, where)


def _check_path(path: Any, where: str, base: str) -> None:
    _check_namespace(path, where)
    if not _is_under(path, base):
        raise ValueError(f"{where} {path!r} is outside the base {base!r}")


def _check_book_name(name: Any, where: str) -> None:
    if not isinstance(name, str) or not _BOOK_NAME_RE.fullmatch(name):
        raise ValueError(f"{where} {_show(name)} is not a book name: 1 to 64 of a-z 0-9 . _ - starting with a letter or "
                         f"digit")
    if name.isdigit():
        raise ValueError(f"{where} {name!r} is all digits, which a link reads as a channel")


def _check_seat(op: dict, where: str, base: str) -> None:
    on, spot = op["on"], f"{where}.on"
    if not isinstance(on, dict) or len(on) != 1 or not set(on) <= {"path", "book", "channel"}:
        raise ValueError(f"{spot} must be exactly one of {{path}}, {{book}} or {{channel}}")
    if "path" in on:
        _check_path(on["path"], f"{spot}.path", base)
    elif "channel" in on:
        _check_channel(on["channel"], f"{spot}.channel")
    else:
        _check_keys(on["book"], f"{spot}.book", ("namespace", "name"))
        _check_path(on["book"]["namespace"], f"{spot}.book.namespace", base)
        _check_book_name(on["book"]["name"], f"{spot}.book.name")
    if not _is_address(op["address"]):
        raise ValueError(f"{where}.address must be a full chain address (ss58, starting with 5), copied exactly; never "
                         f"a handle or a shortened form")
    if op["tier"] not in SEAT_TIERS:
        raise ValueError(f"{where}.tier must be one of {list(SEAT_TIERS)} (got {_show(op['tier'])})")


def _check_op(op: Any, where: str, base: str) -> None:
    if not isinstance(op, dict):
        raise ValueError(f"{where} must be an object")
    name = op.get("op")
    if not isinstance(name, str) or name not in OP_FIELDS:
        raise ValueError(f"{where}.op must be one of {list(OP_FIELDS)} (got {_show(name)})")
    required, optional = OP_FIELDS[name]
    _check_keys(op, f"{where} ({name})", ("id", "op") + required, optional)
    if not isinstance(op["id"], str) or not _ID_RE.fullmatch(op["id"]):
        raise ValueError(f"{where}.id must be 1 to 32 of a-z 0-9 - starting with a letter or digit "
                         f"(got {_show(op['id'])})")
    if "path" in op:
        _check_path(op["path"], f"{where}.path", base)
        if op["path"] == base:
            raise ValueError(f"{where}.path is the base {base!r} itself, which must already exist")
    if "namespace" in op:
        _check_path(op["namespace"], f"{where}.namespace", base)
    if "to" in op:
        _check_path(op["to"], f"{where}.to", base)
    if "channel" in op:
        _check_channel(op["channel"], f"{where}.channel")
    if "display" in op:
        _check_shown(op["display"], f"{where}.display", most=DISPLAY_MAX)
    if "sealed" in op and not isinstance(op["sealed"], bool):
        raise ValueError(f"{where}.sealed must be true or false")
    if "with_contents" in op and op["with_contents"] is not True:     # one spelling: leave it out for an empty one
        raise ValueError(f"{where}.with_contents must be true, or left out")
    if name == "make_book":
        _check_book_name(op["name"], f"{where}.name")
        if op["purpose"] not in BOOK_PURPOSES:
            raise ValueError(f"{where}.purpose must be one of {list(BOOK_PURPOSES)} (got {_show(op['purpose'])})")
    if name == "seat":
        _check_seat(op, where, base)


def _claim(op: dict) -> tuple:
    """`(key, words)`: what this op alone may do in one design. Two ops with one key are a duplicate."""
    name = op["op"]
    if name == "make_namespace":
        return ("namespace", op["path"]), f"make namespace {op['path']}"
    if name == "make_book":
        return ("book", op["namespace"], op["name"]), f"make book {op['name']!r} in {op['namespace']}"
    if name in _CHANNEL_OPS:
        return ("channel", op["channel"]), f"move or retire channel {op['channel']}"
    return ("seat", canonical_json(op["on"]), op["address"]), f"seat {op['address']} in the same place"


def validate_design(params: Any, target: Optional[str] = None) -> None:
    """Check the params of a `design_namespaces` request, digest included; raise `ValueError` in plain words at the
    first thing wrong. `target`, when given, must equal `params.base.path`."""
    _check_keys(params, "params", _PARAM_KEYS)

    design = params["design"]
    _check_keys(design, "design", ("version", "title"), ("note",))
    if type(design["version"]) is not int or design["version"] != DESIGN_VERSION:
        raise ValueError(f"design.version must be {DESIGN_VERSION} (got {_show(design['version'])})")
    _check_shown(design["title"], "design.title", most=TITLE_MAX)
    if "note" in design:
        _check_shown(design["note"], "design.note", most=NOTE_MAX, note=True)

    _check_keys(params["base"], "base", ("path", "seen"))
    base = params["base"]["path"]
    _check_base_path(base, "base.path")
    _check_sha256(params["base"]["seen"], "base.seen")
    if target is not None and target != base:
        raise ValueError(f"target must be the base namespace {base!r} (got {target!r})")

    ops = params["ops"]
    if not isinstance(ops, list) or not 1 <= len(ops) <= OPS_MAX:
        raise ValueError(f"ops must be a list of 1 to {OPS_MAX} changes")
    ids: set = set()
    claims: dict = {}
    for i, op in enumerate(ops):
        _check_op(op, f"ops[{i}]", base)
        if op["id"] in ids:
            raise ValueError(f"ops[{i}].id {op['id']!r} is used twice")
        ids.add(op["id"])
        key, words = _claim(op)
        if key in claims:
            raise ValueError(f"ops {claims[key]!r} and {op['id']!r} both {words}")
        claims[key] = op["id"]

    _check_sha256(params["digest"], "digest")
    if params["digest"] != design_digest(design, params["base"], ops):
        raise ValueError("digest does not match the design, base and ops it came with")
