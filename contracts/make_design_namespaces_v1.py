"""Write `design-namespaces-v1.json`, the vectors of the `design_namespaces` request (contract v1 with its clarifications,
2026-12-22).

Copy the JSON file into any repository that builds, checks or shows a namespace design; it needs nothing from here.

- `canonical_json`: a value, its exact canonical text, and the sha-256 of that text.
- `trees`: `base` and `nodes` (in any order) and their `seen` digest. A namespace's `path` is its own and its `name` the last
  segment; a book's `path` is the namespace that holds it and its `name` its own; null where not known.
- `invalid_trees`: `base` and `nodes` that `tree_digest` refuses.
- `valid`: `target` and `params` (digest included) that every implementation accepts.
- `invalid`: `target` and `params` every implementation refuses. `reason` is the rule broken, in plain words; `error`
  is part of mnem-core's own message (another implementation may word it differently). Each breaks only the rule it
  names: its digest is the right one for its content, except where the vector is about the digest, and in the three
  with a fraction, which has no canonical form (their digest is 64 zeros). One more exception: a make_namespace of `/`
  under the base `/` is both a bad path and the base itself. `57.0` is not here: JavaScript cannot tell
  it from `57`, and Python refuses it.

Addresses are the well-known public development accounts. The file is FROZEN: `tests/test_namespace_design.py`
regenerates it and fails when any output changes. The script refuses to overwrite it unless `--force`; regenerating it
is a contract change (CONTRIBUTING.md).

    .venv/bin/python contracts/make_design_namespaces_v1.py [--force]
"""
from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from mnem_core import namespace_design as nd  # noqa: E402

OUT = HERE / "design-namespaces-v1.json"
ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
ALICE_PREFIX_43 = "5NecBZmeUHQKB9fT4PVSC7mribMBHbvLZbFep5FgG8rpCNS2"      # Alice's key, written for another network

NODES = [
    {"channel": 41, "parent": 12, "kind": "namespace", "path": "/acme/garden", "name": "garden", "sealed": False},
    {"channel": 12, "parent": None, "kind": "namespace", "path": "/acme", "name": "acme", "sealed": False},
    {"channel": 57, "parent": 41, "kind": "book", "path": "/acme/garden", "name": "notes", "sealed": None},
    {"channel": 58, "parent": None, "kind": "book", "path": None, "name": None, "sealed": None},  # little is known
    {"channel": 60, "parent": 12, "kind": "namespace", "path": "/acme/vault", "name": "vault", "sealed": True},
]


def _params(ops, *, base="/acme", design=None, nodes=NODES) -> dict:
    p = {"design": design or {"version": 1, "title": "A garden"},
         "base": {"path": base, "seen": nd.tree_digest(base, nodes)}, "ops": ops}
    return {**p, "digest": nd.design_digest(p["design"], p["base"], p["ops"])}


def _ns(path, id="n1", **more):
    return {"id": id, "op": "make_namespace", "path": path, **more}


def _book(namespace="/acme", name="code", purpose="code", id="b1"):
    return {"id": id, "op": "make_book", "namespace": namespace, "name": name, "purpose": purpose}


def _seat(on, address=ALICE, tier="listener", id="s1"):
    return {"id": id, "op": "seat", "on": on, "address": address, "tier": tier}


def _valid() -> list:
    every = [
        _ns("/acme/lab", "lab", display="The Lab", sealed=False),
        _ns("/acme/lab/deep", "deep", sealed=True),
        _ns("/acme/lab/open", "open"),
        _book("/acme/lab", "code", "code", "code"),
        _book("/acme/lab/open", "seed.list_2", "data", "seeds"),
        {"id": "mv-book", "op": "move_book", "channel": 57, "to": "/acme/lab"},
        {"id": "mv-ns", "op": "move_namespace", "channel": 41, "to": "/acme/lab"},
        {"id": "rm", "op": "retire_namespace", "channel": 60},
        _seat({"path": "/acme/lab"}, ALICE, "listener", "s-path"),
        _seat({"book": {"namespace": "/acme/lab", "name": "code"}}, ALICE, "actant", "s-book"),
        _seat({"channel": 12}, BOB, "actant", "s-chan"),
    ]
    out = [("every op", "/acme", _params(every, design={"version": 1, "title": "Everything",
                                                         "note": "One of each op."}))]
    for op in every:
        out.append((f"one op: {op['op']} ({op['id']})", "/acme", _params([op])))
    out += [
        ("the root as base", "/", _params([_ns("/acme"), _ns("/system-x", "n2")], base="/", nodes=[])),
        ("a non-ASCII title and note", "/acme", _params([_ns("/acme/tamil", display="தோட்டம் 🌱")], design={
            "version": 1, "title": "தோட்டம் – jardín 🌱", "note": "line one\nline two \"quoted\" \\ /"})),
        ("the longest title, 120 characters outside the BMP", "/acme",
         _params([_ns("/acme/a")], design={"version": 1, "title": "🌱" * 120})),
        ("an empty note", "/acme", _params([_ns("/acme/a")], design={"version": 1, "title": "t", "note": ""})),
        ("the longest note", "/acme", _params([_ns("/acme/a")], design={"version": 1, "title": "t", "note": "n" * 2000})),
        ("the longest display", "/acme", _params([_ns("/acme/a", display="d" * 120)])),
        ("joiners and direction marks are ordinary text", "/acme",
         _params([_ns("/acme/a", display="\u05d2\u05df\u200f (1)")], design={"version": 1, "title": "\U0001f469\u200d\U0001f33e"})),
        ("every joiner and direction mark that is allowed", "/acme",
         _params([_ns("/acme/a", display="a\u200c\u200d\u200e\u200f\u061cb")])),
        *((f"{name}, with its joiner", "/acme",
           _params([_ns("/acme/a", display=text)], design={"version": 1, "title": text})) for name, text in (
            ("a Persian title", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"),
            ("a Hindi title", "\u0915\u094d\u200d\u0937"), ("a Malayalam title", "\u0d28\u0d4d\u200d"),
            ("a family emoji title", "\U0001f468\u200d\U0001f469\u200d\U0001f467"))),
        ("a title of one private-use character: not Cc or Cf, so it counts as visible", "/acme",
         _params([_ns("/acme/a")], design={"version": 1, "title": "\ue000"})),
        ("a title of one combining mark: it counts as visible", "/acme",
         _params([_ns("/acme/a")], design={"version": 1, "title": "\u0301"})),
        ("one visible character among invisible ones", "/acme",
         _params([_ns("/acme/a")], design={"version": 1, "title": "\u200b\u3164x"})),
        ("a blank note", "/acme", _params([_ns("/acme/a")], design={"version": 1, "title": "t", "note": " \n"})),
        ("spaces around a title and a display are kept and digested", "/acme",
         _params([_ns("/acme/a", display=" d ")], design={"version": 1, "title": " t "})),
        ("the longest note and display, outside the BMP", "/acme",
         _params([_ns("/acme/a", display="🌱" * 120)], design={"version": 1, "title": "t", "note": "🌱" * 2000})),
        ("the largest channel, 2^53-1", "/acme", _params([{"id": "r", "op": "retire_namespace", "channel": 2**53 - 1}])),
        ("50 ops", "/acme", _params([_ns(f"/acme/n{i}", f"n{i}") for i in range(50)])),
        ("eight levels deep", "/acme", _params([_ns("/acme/b/c/d/e/f/g/h")])),
        ("a 32-character id", "/acme", _params([_ns("/acme/a", "a" * 32)])),
        ("one address seated in two places", "/acme",
         _params([_seat({"channel": 12}), _seat({"channel": 41}, id="s2")])),
        ("two addresses seated in one place", "/acme",
         _params([_seat({"channel": 12}), _seat({"channel": 12}, BOB, id="s2")])),
        ("a book and a namespace of one name", "/acme", _params([_ns("/acme/code"), _book()])),
        ("a channel both seated and moved", "/acme",
         _params([{"id": "m", "op": "move_book", "channel": 57, "to": "/acme"}, _seat({"channel": 57})])),
    ]
    mv = {"id": "m", "op": "move_namespace", "channel": 41, "to": "/acme/lab"}
    out += [("a namespace moved only while it is empty", "/acme", _params([mv])),
            ("the same move, with its contents: another digest", "/acme", _params([{**mv, "with_contents": True}]))]
    a, b = _ns("/acme/a", "a"), _ns("/acme/b", "b")
    out += [("ops in one order", "/acme", _params([a, b])),
            ("the same ops in the other order: another digest", "/acme", _params([b, a]))]
    return [{"name": n, "target": t, "params": p} for n, t, p in out]


def _invalid() -> list:
    out: list = []

    def add(name, reason, error, ops=None, *, target=None, change=None, reseal=True, **kw):
        p = copy.deepcopy(_params(ops if ops is not None else [_ns("/acme/a")], **kw))
        if change:
            change(p)
            if reseal == "fraction":
                p["digest"] = "0" * 64
            elif reseal:
                p["digest"] = nd.design_digest(p["design"], p["base"], p["ops"])
        out.append({"name": name, "reason": reason, "error": error,
                    "target": target or p.get("base", {}).get("path", "/acme"), "params": p})

    closed = "unknown keys are refused at every level"
    gone = "a required field is missing"

    def put(*path, value):
        def go(p):
            for k in path[:-1]:
                p = p[k]
            p[path[-1]] = value
        return go

    def drop(*path):
        def go(p):
            for k in path[:-1]:
                p = p[k]
            del p[path[-1]]
        return go

    # the request
    add("target is not the base", "target equals params.base.path", "target must be the base", target="/acme/a")
    for k in ("design", "base", "ops", "digest"):
        add(f"params without {k}", gone, f"params is missing ['{k}']", change=drop(k), reseal=False)
    add("params: unknown key", closed, "params has unknown field(s) ['who']", change=put("who", value="me"))

    # design
    add("design is not an object", "design is an object", "design must be an object", change=put("design", value="x"))
    add("design: unknown key", closed, "design has unknown field(s)", change=put("design", "by", value="me"))
    add("design without title", gone, "design is missing ['title']", change=drop("design", "title"))
    add("design without version", gone, "design is missing ['version']", change=drop("design", "version"))
    for v in (2, True, "1", None):
        add(f"design.version {json.dumps(v)}", "version is the integer 1", "design.version must be 1",
            change=put("design", "version", value=v))
    add("an empty title", "title is 1 to 120 characters", "design.title must not be blank",
        change=put("design", "title", value=""))
    add("a title of 121", "title is 1 to 120 characters", "design.title is at most 120",
        change=put("design", "title", value="t" * 121))
    add("a title that is a number", "title is a string", "design.title must be a string",
        change=put("design", "title", value=7))
    add("a note of 2001", "note is at most 2000 characters", "design.note is at most 2000",
        change=put("design", "note", value="n" * 2001))
    add("a null note", "an absent optional field is left out, never null", "design.note must be a string",
        change=put("design", "note", value=None))

    add("a title with half a surrogate pair", "text is valid Unicode", "design.title holds a broken character",
        change=put("design", "title", value="a\ud800"))
    add("design.version 1.5", "no floats anywhere", "design.version must be 1", change=put("design", "version", value=1.5),
        reseal="fraction")

    # base
    add("base: unknown key", closed, "base has unknown field(s)", change=put("base", "channel", value=12))
    add("base without seen", gone, "base is missing ['seen']", change=drop("base", "seen"))
    add("base without path", gone, "base is missing ['path']", change=drop("base", "path"))
    for name, v in (("in uppercase", "A" * 64), ("of 63", "a" * 63), ("with 0x", "0x" + "a" * 62),
                    ("with a trailing newline", "a" * 64 + "\n"), ("null", None)):
        add(f"base.seen {name}", "seen is 64 lowercase hex", "base.seen must be a sha-256",
            change=put("base", "seen", value=v))
    rm = {"id": "r", "op": "retire_namespace", "channel": 60}      # names no path, so only the base can be wrong
    for v in ("/system", "/directory", "/directory/people"):
        add(f"base is {v}", "/system and /directory, and below, are refused", "which a design never touches", [rm],
            change=put("base", "path", value=v))
    add("base with a trailing slash", "paths use validate_namespace_path", "base.path: namespace path", [rm],
        change=put("base", "path", value="/acme/"))

    # ops
    count = "ops is a list of 1 to 50"
    add("no ops", count, "ops must be a list of 1 to 50", [])
    add("51 ops", count, "ops must be a list of 1 to 50", [_ns(f"/acme/n{i}", f"n{i}") for i in range(51)])
    add("ops is an object", count, "ops must be a list of 1 to 50", change=put("ops", value={}))
    add("an op that is a string", "each op is an object", "ops[0] must be an object", ["make_namespace"])
    known = "op is one of the six"
    add("an unknown op", known, "ops[0].op must be one of", [{"id": "x", "op": "rename_namespace", "channel": 4}])
    add("an op that is a list", known, "ops[0].op must be one of", [{"id": "x", "op": ["seat"]}])
    add("an op without op", known, "ops[0].op must be one of", [{"id": "x", "path": "/acme/a"}])
    add("an op without id", gone, "is missing ['id']", change=drop("ops", 0, "id"))
    for v in ("", "A", "-a", "a_b", "a" * 33, "a\n", 1, None):
        add(f"id {json.dumps(v)}", "id matches [a-z0-9][a-z0-9-]{0,31}", "ops[0].id must be 1 to 32",
            [_ns("/acme/a", v)])
    add("one id twice", "ids are unique", "ops[1].id 'n1' is used twice", [_ns("/acme/a"), _ns("/acme/b")])

    # each op's own fields
    every = _valid()[0]["params"]["ops"]
    seen_ops: set = set()
    for op in every:
        if op["op"] in seen_ops:
            continue
        seen_ops.add(op["op"])
        add(f"{op['op']}: unknown key", closed, f"({op['op']}) has unknown field(s) ['colour']",
            [{**op, "colour": "red"}])
        for f in nd.OP_FIELDS[op["op"]][0]:
            add(f"{op['op']} without {f}", gone, f"({op['op']}) is missing ['{f}']",
                [{k: v for k, v in op.items() if k != f}])
    add("retire_namespace with a place to go", closed, "has unknown field(s) ['to']",
        [{"id": "r", "op": "retire_namespace", "channel": 60, "to": "/acme"}])
    # what the custodian is shown
    add("an empty display", "display is 1 to 120 characters", "ops[0].display must not be blank",
        [_ns("/acme/a", display="")])
    add("a display of 121", "display is 1 to 120 characters", "ops[0].display is at most 120",
        [_ns("/acme/a", display="d" * 121)])
    for name, v in (("spaces", "   "), ("a no-break space", "\u00a0"), ("an ideographic space", "\u3000"),
                    ("a byte order mark", "\ufeff"), *((f"U+{c:04X}", chr(c)) for c in (
                        0x1680, *range(0x2000, 0x200b), 0x202f, 0x205f))):
        blank = "title and display are not blank after trimming"
        add(f"a title of only {name}", blank, "design.title must not be blank", change=put("design", "title", value=v))
        add(f"a display of only {name}", blank, "ops[0].display must not be blank", [_ns("/acme/a", display=v)])
    for v in (0x00ad, 0x061c, 0x115f, 0x1160, 0x200b, 0x200d, 0x200e, 0x2060, 0x2800, 0x3164, 0xffa0, 0xe0041):
        see = "title and display have at least one visible character"
        add(f"a title of only U+{v:04X}", see, "design.title must not be blank", change=put("design", "title", value=chr(v)))
        add(f"a display of only U+{v:04X}", see, "ops[0].display must not be blank", [_ns("/acme/a", display=chr(v))])
    add("a title of several invisible characters", "title and display have at least one visible character",
        "design.title must not be blank", change=put("design", "title", value=" \u200b\u3164 "))
    for v in (0x00, 0x01, 0x09, 0x0a, 0x0b, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9b, 0x9f, 0x2028, 0x2029,
              *range(0x202a, 0x202f), *range(0x2066, 0x206a)):
        hidden, text = "no control, line-separator or bidirectional-override character", f"a{chr(v)}b"
        add(f"a title with U+{v:04X}", hidden, f"design.title holds a hidden character (U+{v:04X})",
            change=put("design", "title", value=text))
        add(f"a display with U+{v:04X}", hidden, f"ops[0].display holds a hidden character (U+{v:04X})",
            [_ns("/acme/a", display=text)])
        if v != 0x0a:
            add(f"a note with U+{v:04X}", hidden + " but newline", f"design.note holds a hidden character (U+{v:04X})",
                change=put("design", "note", value="one\n" + text))
    add("a note with a carriage return", "a note's only newline character is U+000A",
        "design.note holds a hidden character (U+000D)", change=put("design", "note", value="one\r\ntwo"))
    add("a note with half a surrogate pair", "text is valid Unicode", "design.note holds a broken character",
        change=put("design", "note", value="a\ud800"))
    add("a display with half a surrogate pair", "text is valid Unicode", "ops[0].display holds a broken character",
        [_ns("/acme/a", display="a\ud800")])
    # the base itself
    add("a design that makes its own base", "make_namespace never names base.path", "ops[0].path is the base",
        [_ns("/acme")])
    add("a null display", "an absent optional field is left out, never null", "ops[0].display must be a string",
        [_ns("/acme/a", display=None)])
    for v in (1, "true", None):
        add(f"sealed {json.dumps(v)}", "sealed is a bool", "ops[0].sealed must be true or false",
            [_ns("/acme/a", sealed=v)])
    for v in (False, None, 1, 0, "true", [], {}):
        add(f"with_contents {json.dumps(v)}", "with_contents is true or left out", "ops[0].with_contents must be true",
            [{"id": "m", "op": "move_namespace", "channel": 41, "to": "/acme/lab", "with_contents": v}])
    for op in ({"id": "m", "op": "move_book", "channel": 57, "to": "/acme"},
               {"id": "m", "op": "retire_namespace", "channel": 41}, _ns("/acme/a"), _book(), _seat({"channel": 12})):
        add(f"{op['op']} with_contents", "only move_namespace takes with_contents",
            f"({op['op']}) has unknown field(s) ['with_contents']", [{**op, "with_contents": True}])
    for v in ("notes", "", None, ["code"]):
        add(f"purpose {json.dumps(v)}", "purpose is code or data", "ops[0].purpose must be one of",
            [_book(purpose=v)])
    for v in ("", "My Book", "a/b", "-a", "é", "a" * 65, "a\n", 5):
        add(f"book name {json.dumps(v)}", "name is a book name: [a-z0-9][a-z0-9._-]{0,63}", "is not a book name",
            [_book(name=v)])
    add("book name all digits", "a book name is never all digits", "is all digits", [_book(name="42")])
    chan = "channel is an integer from 1 to 2^53-1"
    for op, more in (("move_book", {"to": "/acme"}), ("move_namespace", {"to": "/acme"}), ("retire_namespace", {})):
        for v in (0, -1, 2**53, True, "57", None):
            add(f"{op} channel {json.dumps(v)}", chan, "ops[0].channel must be a channel number",
                [{"id": "c", "op": op, "channel": v, **more}])

    add("move_book channel 1.5", "no floats anywhere", "ops[0].channel must be a channel number",
        [{"id": "c", "op": "move_book", "channel": 57, "to": "/acme"}], change=put("ops", 0, "channel", value=1.5),
        reseal="fraction")
    add("seat on channel 1.5", "no floats anywhere", "ops[0].on.channel must be a channel number",
        [_seat({"channel": 12})], change=put("ops", 0, "on", "channel", value=1.5), reseal="fraction")

    # paths, everywhere a path may stand
    places = {
        "make_namespace.path": lambda p: _ns(p),
        "make_book.namespace": lambda p: _book(p),
        "move_book.to": lambda p: {"id": "m", "op": "move_book", "channel": 57, "to": p},
        "move_namespace.to": lambda p: {"id": "m", "op": "move_namespace", "channel": 41, "to": p},
        "seat.on.path": lambda p: _seat({"path": p}),
        "seat.on.book.namespace": lambda p: _seat({"book": {"namespace": p, "name": "code"}}),
    }
    for where, make in places.items():
        add(f"{where} outside the base", "every path is at or under base.path", "is outside the base", [make("/other")])
        add(f"{where} beside the base", "every path is at or under base.path", "is outside the base", [make("/acme2")])
        add(f"{where} in /system", "/system and /directory, and below, are refused", "which a design never touches",
            [make("/system/x")], base="/", nodes=[])
        add(f"{where} is the root", "paths use validate_namespace_path (only base.path may be /)", "root namespace",
            [make("/")], base="/", nodes=[])
        add(f"{where} is a number", "paths use validate_namespace_path", "must be a string", [make(12)])
    add("make_namespace /directory", "/system and /directory, and below, are refused", "which a design never touches",
        [_ns("/directory")], base="/", nodes=[])
    add("nine levels deep", "depth is at most 8", "at most 8", [_ns("/acme/b/c/d/e/f/g/h/i")])
    add('path "acme/a"', "paths use validate_namespace_path", "ops[0].path: namespace path", [_ns("acme/a")],
        base="/", nodes=[])
    for v in ("/acme/A", "/acme//a", "/acme/a/", "/acme/..", "/acme/a.b", "/acme/42", "/acme/a\n"):
        add(f"path {json.dumps(v)}", "paths use validate_namespace_path", "ops[0].path: namespace path", [_ns(v)])

    # seats
    one = "on is exactly one of {path}, {book}, {channel}"
    for name, v in (("nothing", {}), ("two places", {"path": "/acme", "channel": 12}), ("a string", "/acme"),
                    ("an unknown place", {"handle": "sam"})):
        add(f"seat on {name}", one, "ops[0].on must be exactly one of", [_seat(v)])
    add("seat on a book: unknown key", closed, "ops[0].on.book has unknown field(s)",
        [_seat({"book": {"namespace": "/acme", "name": "code", "channel": 5}})])
    add("seat on a book without name", gone, "ops[0].on.book is missing ['name']",
        [_seat({"book": {"namespace": "/acme"}})])
    add("seat on a book with a bad name", "name is a book name: [a-z0-9][a-z0-9._-]{0,63}", "is not a book name",
        [_seat({"book": {"namespace": "/acme", "name": "My Book"}})])
    for v in (0, 2**53, True, "12"):
        add(f"seat on channel {json.dumps(v)}", chan, "ops[0].on.channel must be a channel number",
            [_seat({"channel": v})])
    for name, v in (("a handle", "sam"), ("shortened", "5Grwva…utQY"), ("shortened with dots", "5Grwva...utQY"),
                    ("a public key", "0x" + "d4" * 32), ("with a space", ALICE + " "), ("null", None),
                    ("with a wrong last character", ALICE[:-1] + "z"), ("of another network", ALICE_PREFIX_43), ("too large for 35 bytes", "z" * 48)):
        add(f"seat address {name}", "address is a full ss58 address, never a handle or a shortened form",
            "ops[0].address must be a full chain address", [_seat({"channel": 12}, v)])
    for v in ("writer", "Actant", None):
        add(f"seat tier {json.dumps(v)}", "tier is actant or listener", "ops[0].tier must be one of",
            [_seat({"channel": 12}, tier=v)])

    # duplicates
    add("one namespace made twice", "two make_namespace of one path", "both make namespace /acme/a",
        [_ns("/acme/a"), _ns("/acme/a", "n2", sealed=True)])
    add("one book made twice", "two books of one namespace + name", "both make book 'code' in /acme",
        [_book(), _book(purpose="data", id="b2")])
    mv = {"id": "m", "op": "move_book", "channel": 57, "to": "/acme"}
    chan2 = "two ops moving or retiring one channel"
    add("one channel moved twice", chan2, "both move or retire channel 57", [mv, {**mv, "id": "m2", "to": "/acme/garden"}])
    add("one channel moved and retired", chan2, "both move or retire channel 57",
        [mv, {"id": "r", "op": "retire_namespace", "channel": 57}])
    add("one channel moved as a book and as a namespace", chan2, "both move or retire channel 57",
        [mv, {**mv, "id": "m2", "op": "move_namespace"}])
    for name, on in (("path", {"path": "/acme"}), ("channel", {"channel": 12}),
                     ("book", {"book": {"namespace": "/acme", "name": "code"}})):
        add(f"one seat twice, by {name}, at two tiers", "the same seat (on, address) twice", "in the same place",
            [_seat(on), _seat(on, tier="actant", id="s2")])
    # the digest
    match = "digest is the digest of design, base and ops"
    add("digest of other content", match, "digest does not match", change=put("design", "title", value="Changed"),
        reseal=False)
    add("ops reordered after the digest", match, "digest does not match", [_ns("/acme/a", "a"), _ns("/acme/b", "b")],
        change=lambda p: p["ops"].reverse(), reseal=False)
    add("digest in uppercase", "digest is 64 lowercase hex", "digest must be a sha-256",
        change=lambda p: p.update(digest=p["digest"].upper()), reseal=False)
    return out


def _canonical() -> list:
    values = [
        {"b": 1, "a": [True, False, None, -3], "A": {}},
        "é தோ 🌱",
        "\x00\x1f\x7f\u2028\"\\/\b\f\n\r\t<>&",
        {"title": "", "ops": []},
    ]
    return [{"value": v, "text": nd.canonical_json(v).decode("ascii"),
             "sha256": hashlib.sha256(nd.canonical_json(v)).hexdigest()} for v in values]


def _invalid_trees() -> list:
    n = NODES[1]
    cases = [
        ("one channel twice", "each channel appears once", "names channel 12 twice", [n, n]),
        ("unknown key", "unknown keys are refused at every level", "unknown field(s) ['seats']", [{**n, "seats": []}]),
        ("no sealed", "every node has all six keys, null when unknown", "is missing ['sealed']",
         [{k: v for k, v in n.items() if k != "sealed"}]),
        ("channel true", "channel is an integer from 1 to 2^53-1", "channel must be a channel number",
         [{**n, "channel": True}]),
        ("channel 2^53", "channel is an integer from 1 to 2^53-1", "channel must be a channel number",
         [{**n, "channel": 2**53}]),
        ("parent 0", "parent is an integer from 1 to 2^53-1, or null", "parent must be a channel number", [{**n, "parent": 0}]),
        ("parent 2^53", "parent is an integer from 1 to 2^53-1, or null", "parent must be a channel number",
         [{**n, "parent": 2**53}]),
        ("path 5", "path and name are strings or null", "path must be a string", [{**n, "path": 5}]),
        ("name with half a surrogate pair", "text is valid Unicode", "name holds a broken character",
         [{**n, "name": "a\ud800"}]),
        ("kind team", "kind is namespace or book", "kind must be one of", [{**n, "kind": "team"}]),
        ("sealed 0", "sealed is a bool or null", "sealed must be true, false or null", [{**n, "sealed": 0}]),
        ("name 5", "path and name are strings or null", "name must be a string", [{**n, "name": 5}]),
    ]
    return [{"name": a, "reason": b, "error": c, "base": "/acme", "nodes": d} for a, b, c, d in cases]


def build() -> dict:
    return {
        "format": "mnem-core/design-namespaces",
        "version": 1,
        "about": "Vectors of the design_namespaces request, contract v1. Made by contracts/"
                 "make_design_namespaces_v1.py in mnem-core, whose docstring says what each list holds.",
        "canonical_json": _canonical(),
        "trees": [{"name": n, "base": b, "nodes": t, "seen": nd.tree_digest(b, t)} for n, b, t in (
            ("an empty root", "/", []), ("a small tree, not in channel order", "/acme", NODES),
            ("a base below the top: its parent is outside the tree and still named", "/acme/garden",
             [NODES[0], NODES[2]]),
            ("the same tree in channel order: the same digest", "/acme", sorted(NODES, key=lambda x: x["channel"])))],
        "invalid_trees": _invalid_trees(),
        "valid": _valid(),
        "invalid": _invalid(),
    }


def dump(vectors: dict) -> str:
    """ASCII only, so a copy survives any editor; one vector per line, so a diff names the vector that changed."""
    lines = []
    for k, v in vectors.items():
        if isinstance(v, list):
            body = ",\n".join("  " + json.dumps(x, sort_keys=True) for x in v)
            lines.append(f" {json.dumps(k)}: [\n{body}\n ]")
        else:
            lines.append(f" {json.dumps(k)}: {json.dumps(v)}")
    return "{\n" + ",\n".join(lines) + "\n}\n"


if __name__ == "__main__":
    if OUT.exists() and "--force" not in sys.argv[1:]:
        raise SystemExit(f"{OUT.name} exists and is frozen; pass --force to change the contract")
    OUT.write_text(dump(build()), encoding="utf-8")
    print(f"wrote {OUT}")
