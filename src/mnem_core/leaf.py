"""The content leaf yObj — a `document` whose `source.ypath` points at the sealed bytes (preservation model).

In the tree-backed book, an ingested item's leaf is a real `document` yObj (concrete; inherits `media`;
requires exactly ``source.{ypath, mime_type}`` + base's six fields — no thumbnail/dimensions), NOT the raw
bytes. The bytes live content-addressed at ``files/blake3/<ab>/<cd>/<hash>.ydata``; the leaf's
``source.ypath`` is the self-contained ``/<book>/files/…`` address pointing at them (``content.files``).

Copying this exact yObj into another channel makes it a **shortcut** there — its ``source.ypath`` still
names the original content book, so ``is_shortcut`` (ypath.book ≠ home) is true. ``build_document_leaf``
validates through the bundled-schema gate, so this needs no schema change.
"""
from __future__ import annotations

import re
from typing import Optional
from uuid import NAMESPACE_URL, uuid5

from . import media_meta
from .files import parse_ypath, ypath_for
from .schema import validate_yobj

DOCUMENT_YTYPE = "/ytypes/document/"
_YTYPE_LABEL = {"/ytypes/video/": "Video", "/ytypes/image/": "Image",
                "/ytypes/audio/": "Audio", "/ytypes/document/": "Document"}
_NAME_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _source(mime_type: str, ypath: str, chunked: Optional[dict]) -> dict:
    """A record's `source`, with the chunked declaration when `chunked` (`{"chunks", "size"}`) is given."""
    source = {"mime_type": mime_type, "ypath": ypath}
    if chunked is None:
        return source
    from .chunked import declare_layout
    return declare_layout(source, chunks=chunked["chunks"], size=chunked["size"])


def _safe_name(label: str) -> str:
    """A schema-valid `name` (``^[a-zA-Z0-9_-]+$``) from a label's last path segment."""
    seg = label.rstrip("/").rsplit("/", 1)[-1]
    return _NAME_RE.sub("_", seg).strip("_") or "item"


def build_document_leaf(book_uuid: str, kuri: str, *, mime_type: str,
                        native_path: Optional[str] = None, label: Optional[str] = None,
                        description: Optional[str] = None, chunked: Optional[dict] = None) -> dict:
    """Build a schema-valid `document` leaf yObj for ``kuri`` stored on ``book_uuid``.

    ``chunked`` (``{"chunks", "size"}``, from ``put_stream``) declares that ``kuri`` is a chunked manifest
    (``content.chunked.declare_layout``), so copiers follow the declaration instead of opening objects.

    ``source.ypath`` is the self-contained ``/<book>/files/…`` address (so the leaf is portable and a copy
    of it elsewhere is a shortcut). ``native_path`` is recorded as **provenance** (chain-of-custody that
    survives reorganization — the virtual folder may differ from the source layout). Validates via
    ``validate_yobj`` (raises ``YObjValidationError`` on any failure) and returns the yObj dict."""
    disp = label or native_path or kuri
    yobj = {
        "ytype": DOCUMENT_YTYPE,
        "ytype_label": "Document",
        "name": _safe_name(disp),
        "label": disp,
        "description": description or f"Content leaf for {disp}.",
        "uuid": str(uuid5(NAMESPACE_URL, f"{book_uuid}:{native_path or kuri}")),
        "source": _source(mime_type, ypath_for(book_uuid, kuri), chunked),
        "graph": [],
    }
    if native_path is not None:
        yobj["provenance"] = {"native_path": native_path}   # denormalized chain-of-custody (optional field)
    # require_schema (NOT strict): the leaf MUST be a known concrete type with all its required fields +
    # correct structure (a typo'd/unknown leaf ytype is rejected, never a silent lenient pass) — but the top
    # level stays OPEN, so a leaf is FREE to carry extra descriptive fields beyond the schema.
    validate_yobj(yobj, require_schema=True)  # strict-exempt: a leaf's top level is deliberately OPEN so it
    # can carry extra descriptive fields beyond its schema (see the note above).
    return yobj


DERIVED_FROM = "axiom:derivedFrom"   # the media yObj ← the source medium it was ingested from (provenance)


def build_media_leaf(book_uuid: str, kuri: str, *, mime_type: str, size: Optional[int] = None,
                     dimensions: Optional[dict] = None, duration: Optional[float] = None,
                     extracted_metadata: Optional[dict] = None, thumbnail: Optional[str] = None,
                     source_medium: Optional[str] = None,
                     native_path: Optional[str] = None, rich: Optional[dict] = None,
                     label: Optional[str] = None, description: Optional[str] = None,
                     chunked: Optional[dict] = None) -> dict:
    """Build a schema-valid media leaf yObj — the RIGHT ytype for the mime (`video`/`image`/`media`/
    `document`) carrying MAXIMUM metadata, so the yObj alone describes the file.

    `dimensions`/`duration`/`extracted_metadata` come from `media_meta.extract` (the require-an-extractor
    path). Required fields are enforced here too: a `video` needs `dimensions`+`duration`, an `image` needs
    `dimensions` — missing ⇒ `YObjValidationError` from the gate. `size` (+ any extras) is folded into
    `extracted_metadata` (the schema has no first-class size field). Like `build_document_leaf`, the
    `source.ypath` is self-contained (here a content-addressed `files/blake3/…` byte path), so a copy
    elsewhere is a shortcut. No schema change."""
    return _assemble_media_leaf(book_uuid, ypath=ypath_for(book_uuid, kuri),
                                uuid_seed=native_path or kuri, disp=label or native_path or kuri,
                                mime_type=mime_type, size=size, dimensions=dimensions, duration=duration,
                                extracted_metadata=extracted_metadata, thumbnail=thumbnail,
                                source_medium=source_medium, native_path=native_path, rich=rich,
                                description=description, chunked=chunked)


def build_native_media_leaf(book_uuid: str, native_rel: str, *, mime_type: str, size: Optional[int] = None,
                            dimensions: Optional[dict] = None, duration: Optional[float] = None,
                            extracted_metadata: Optional[dict] = None, thumbnail: Optional[str] = None,
                            source_medium: Optional[str] = None, rich: Optional[dict] = None,
                            label: Optional[str] = None, description: Optional[str] = None) -> dict:
    """C2 read-as-is media leaf: identical to `build_media_leaf` but the `source.ypath` is a
    `files/native/<rel>` byte path served IN PLACE off the medium (no CAS copy / re-seal), for TB-scale
    accessioning. `native_rel` is the file's path ON THE MEDIUM (it also seeds the deterministic uuid). The
    same metadata gate applies (video needs dimensions+duration, image needs dimensions+thumbnail)."""
    from .native import native_ypath_for
    return _assemble_media_leaf(book_uuid, ypath=native_ypath_for(book_uuid, native_rel),
                                uuid_seed=native_rel, disp=label or native_rel,
                                mime_type=mime_type, size=size, dimensions=dimensions, duration=duration,
                                extracted_metadata=extracted_metadata, thumbnail=thumbnail,
                                source_medium=source_medium, native_path=native_rel, rich=rich,
                                description=description)


# Never let a passthrough field overwrite the leaf's own identity or structure, however the extractor
# labelled it. `media_meta.extract` returns archivist facts, but it reads a FILE, and an attacker-supplied
# EXIF/probe field named `ytype` or `source` must not be able to retype a leaf or repoint its bytes.
_RICH_RESERVED = frozenset({"ytype", "ytype_label", "ytype_version", "ytype_uri", "name", "label",
                            "description", "uuid", "source", "graph", "thumbnail", "provenance",
                            "dimensions", "duration", "extracted_metadata"})


def _assemble_media_leaf(book_uuid: str, *, ypath: str, uuid_seed: str, disp: str, mime_type: str,
                         size: Optional[int], dimensions: Optional[dict], duration: Optional[float],
                         extracted_metadata: Optional[dict], thumbnail: Optional[str],
                         source_medium: Optional[str], native_path: Optional[str],
                         description: Optional[str], rich: Optional[dict] = None,
                         chunked: Optional[dict] = None) -> dict:
    """Shared media-leaf assembly over an already-resolved `source.ypath` (blake3 OR native) — the only
    difference between the two surfaces is the byte path; the ytype/metadata/validation are identical.

    `rich` is `media_meta.extract`'s FLAT archivist facts — `captured_at`, `camera_make`, `camera_model`,
    `lens`, `iso`, `focal_length`, `aperture`, `exposure`, `orientation`, `latitude`/`longitude`/`altitude`
    for a still, and `codec`/`frame_rate`/`sample_rate`/`channels`/`bitrate` for a container. They belong on
    the leaf: without them the extractor computed the whole vocabulary and the only surviving trace was the
    raw `extracted_metadata.exif` dump, so nothing could sort a folder by capture date or find a photo by
    place without re-opening every blob. The top level of a media leaf is deliberately open
    (`require_schema`, never `strict`), so no schema changes to carry them."""
    ytype = media_meta.classify(mime_type)
    em = dict(extracted_metadata or {})
    if size is not None:
        em.setdefault("size_bytes", size)
    yobj: dict = {
        "ytype": ytype,
        "ytype_label": _YTYPE_LABEL.get(ytype, "Document"),
        "name": _safe_name(disp),
        "label": disp,
        "description": description or f"{_YTYPE_LABEL.get(ytype, 'Document')} leaf for {disp}.",
        "uuid": str(uuid5(NAMESPACE_URL, f"{book_uuid}:{uuid_seed}")),
        "source": _source(mime_type, ypath, chunked),
        "graph": [],
    }
    if dimensions is not None:
        yobj["dimensions"] = dimensions
    if duration is not None:
        yobj["duration"] = duration
    if em:
        yobj["extracted_metadata"] = em
    if thumbnail is not None:                              # image (imedia) REQUIRES thumbnail; video may carry a poster
        yobj["thumbnail"] = {"ypath": thumbnail} if isinstance(thumbnail, str) else thumbnail
    if native_path is not None:
        yobj["provenance"] = {"native_path": native_path}
    for k, v in (rich or {}).items():
        if k not in _RICH_RESERVED and v is not None:
            yobj.setdefault(k, v)
    if source_medium:                                     # PROVENANCE edge: where the content was ingested FROM
        seg = source_medium.rstrip("/").rsplit("/", 1)[-1]
        yobj["graph"].append({"predicate": DERIVED_FROM, "ytype": "/ytypes/storage/",
                              "ytype_label": "Storage", "yobj": source_medium,
                              "yobj_label": seg[:-5] if seg.endswith(".yobj") else seg})
    # require_schema (NOT strict): the right concrete type with its required structure is enforced (video
    # needs dimensions+duration, image needs dimensions+thumbnail, audio needs duration) while the top level
    # stays OPEN — a media leaf is free to carry any extra descriptive fields beyond the schema.
    validate_yobj(yobj, require_schema=True)  # strict-exempt: a media leaf's top level is deliberately OPEN
    # for extracted/descriptive metadata beyond the schema (see the note above).
    return yobj


def is_shortcut(leaf_yobj: dict, home_book_uuid: str) -> bool:
    """True iff this leaf is a **shortcut** in `home_book_uuid` — i.e. its `source.ypath` names a *different*
    book (the bytes live in another channel). The whole detection rule: `ypath.book ≠ home`. The frontend
    renders a shortcut badge on a True (for an all-shortcut index channel, signal it at the channel level).
    A leaf with no/parse-failing `source.ypath` is not a shortcut."""
    ypath = (leaf_yobj.get("source") or {}).get("ypath")
    if not ypath:
        return False
    try:
        book, _rest = parse_ypath(ypath)                  # content-addressed files/blake3 form
    except ValueError:
        try:
            from .native import parse_native_ypath        # read-as-is files/native form
            book, _rest = parse_native_ypath(ypath)
        except ValueError:
            return False
    return book != home_book_uuid
