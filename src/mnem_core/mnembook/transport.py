"""Chain-submit TRANSPORT — sign LOCALLY, submit over the best reachable path (direct RPC or a keyless
HTTP relayer), chosen by situation. Reusable across ops/*.

WHY THIS EXISTS
    A joiner finishing registration (`ops/register-join.py` → `set_principal_channel`) is handed a node
    RPC that is very often a PRIVATE `ws://10.x` the joiner CANNOT route to. `mnembook.client.connect(...)`
    then blocks ~60s on the dead socket before failing (the "60s+ hang"). This transport PROBES
    reachability with a SHORT timeout and, when the RPC is not reachable, SIGNS the extrinsic LOCALLY and
    hands the SIGNED payload to a keyless relayer over HTTP. Keys NEVER leave the machine — only the signed
    payload (or, in the prepare variant, only a signature) crosses the wire.

PATH SELECTION (`submit_extrinsic`)
    - rpc_url present AND reachable  → direct-RPC submit via `mnembook.client` (unchanged behaviour).
    - else relayer_url present       → sign locally + POST to the relayer.
    - both present                   → prefer the reachable RPC, else fall back to the relayer.
    - neither usable                 → a clear `TransportError` (never a silent hang).

RELAYER CONTRACT — see `RelayerConfig`. !!! ASSUMED / VERIFY AGAINST THE LIVE RELAYER !!!
"""
from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from .client import MODULE, ChainError
from .client import connect as _default_connect

# A private RPC that is unreachable must fail FAST — not after the full websocket handshake timeout. This
# is the probe budget (seconds); the submit budget below bounds the relayer HTTP round-trip.
DEFAULT_PROBE_TIMEOUT = 2.5
DEFAULT_SUBMIT_TIMEOUT = 45.0


class TransportError(ChainError):
    """No usable submit path (neither a reachable RPC nor a working relayer), or a relayer HTTP failure.
    Subclasses `ChainError` so existing `except ChainError` callers keep catching submit failures."""


@dataclass(frozen=True)
class Call:
    """A chain call to submit, path-agnostic. The RPC path composes+signs+submits it directly; the relayer
    path signs it locally then posts the signed payload. `module` defaults to the Metarium pallet."""
    call_function: str
    params: dict
    module: str = MODULE
    sudo: bool = False


def set_principal_channel_call(channel_id: int) -> "Call":
    """The joiner's one self-keyed act, as a transport `Call` (see `ops/register-join.py`)."""
    return Call("set_principal_channel", {"channel_id": int(channel_id)})


@dataclass
class SubmitResult:
    """Normalized result of a submit over EITHER path — so callers don't branch on transport."""
    via: str                                 # "rpc" | "relayer"
    success: bool
    tx_hash: Optional[str] = None
    block_hash: Optional[str] = None
    block_number: Optional[int] = None
    status: Optional[str] = None
    events: list = field(default_factory=list)
    error: Optional[str] = None
    raw: Any = None


# ---------------------------------------------------------------------------------------------------------
# Reachability probe — the fail-fast that turns a 60s hang into a sub-3s fallback.
# ---------------------------------------------------------------------------------------------------------
def _hostport(ws_url: str) -> "tuple[str, int]":
    parts = urlsplit(ws_url if "://" in ws_url else "ws://" + ws_url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme in ("wss", "https") else 80)
    return host, port


def _tcp_probe(host: str, port: int, timeout: float) -> bool:
    """A short-timeout TCP connect. A private/unroutable `ws://10.x`, a refused port, or a DNS failure all
    raise `OSError` (incl. `socket.timeout`) → False, FAST — without waiting on the full ws handshake."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_reachable(ws_url, *, timeout: float = DEFAULT_PROBE_TIMEOUT,
                    connect_probe: "Optional[Callable[[str, int, float], bool]]" = None) -> bool:
    """Is the node RPC reachable within `timeout` seconds? `ws_url` is a single URL or a list (any one
    reachable ⇒ True). `connect_probe(host, port, timeout)` is injectable for tests. Never raises."""
    urls = [ws_url] if isinstance(ws_url, str) else [u for u in (ws_url or []) if u]
    probe = connect_probe or _tcp_probe
    for url in urls:
        try:
            host, port = _hostport(url)
        except Exception:  # noqa: BLE001 — a malformed URL is simply "not reachable"
            continue
        if probe(host, port, timeout):
            return True
    return False


# ---------------------------------------------------------------------------------------------------------
# Direct-RPC path — reuses the existing, gated `mnembook.client` submit machinery (audit + approval).
# ---------------------------------------------------------------------------------------------------------
def submit_via_rpc(call: "Call", *, signer: Any, rpc_url,
                   connect_fn: "Optional[Callable[..., Any]]" = None, auto_sign: bool = True) -> "SubmitResult":
    """Compose + sign + submit `call` over a live node RPC via `mnembook.client`. `connect_fn(url, auto_sign=)`
    is injectable for tests (defaults to `mnembook.client.connect`)."""
    connect_fn = connect_fn or _default_connect
    client = connect_fn(rpc_url, auto_sign=auto_sign)
    receipt = client.submit_call(call.module, call.call_function, call.params, signer=signer, sudo=call.sudo)
    return _result_from_receipt("rpc", receipt)


def _result_from_receipt(via: str, receipt: Any) -> "SubmitResult":
    """Normalize either a `_receipt_dict` (relayer JSON) or a live `ExtrinsicReceipt` into a SubmitResult.
    The direct-RPC path only returns on success (`_submit` raises `ChainError` on failure)."""
    if isinstance(receipt, dict):  # the relayer's `_receipt_dict` shape
        return SubmitResult(
            via=via, success=bool(receipt.get("success", False)),
            tx_hash=receipt.get("extrinsic_hash") or receipt.get("tx_hash"),
            block_hash=receipt.get("block_hash"), block_number=receipt.get("block_number"),
            status=receipt.get("status") or ("in_block" if receipt.get("success") else "failed"),
            events=receipt.get("events") or [], error=receipt.get("error"), raw=receipt)
    ok = bool(getattr(receipt, "is_success", True))
    return SubmitResult(
        via=via, success=ok, tx_hash=getattr(receipt, "extrinsic_hash", None),
        block_hash=getattr(receipt, "block_hash", None), block_number=None,
        status="in_block" if ok else "failed",
        error=None if ok else getattr(receipt, "error_message", None), raw=receipt)


# ---------------------------------------------------------------------------------------------------------
# Relayer path — sign LOCALLY, POST the signed payload to a keyless HTTP relayer.
# ---------------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class RelayerConfig:
    """The keyless chain-relayer HTTP contract.

    !!! ASSUMED CONTRACT — VERIFY AGAINST THE LIVE RELAYER BEFORE PRODUCTION USE. !!!
    No relayer SERVER is wired in-repo yet (grep: no route serves these). This contract is PINNED to the
    primitives that ALREADY exist in `mnembook.client` — a relayer is the thin HTTP skin over them:

      CONTEXT (read, keyless)  GET {base_url}{context_path}[?address=<ss58>]
        → the JSON `MnembookClient.signing_context()` returns:
          {genesis, spec_version, transaction_version, metadata_hex}  (+ `nonce` when ?address is given,
          from `account_next_index`). A local signer caches metadata by spec_version and builds OFFLINE.

      SUBMIT (write, keyless)  POST {base_url}{submit_path}  body {<extrinsic_field>: "0x<signed-hex>"}
        → the JSON `MnembookClient.submit_signed_extrinsic()` returns (the `_receipt_dict` shape):
          {success, block_hash, extrinsic_hash, block_number, events, error}.

    Only the SIGNED extrinsic hex crosses the wire — NEVER key material. Every path/field is configurable
    so the shape can be re-pointed once the live relayer is pinned.

    (An alternative keyless shape — the PREPARE path, `prepare_signing_payload` / `submit_prepared`, also
    already in `mnembook.client` — sends only a SIGNATURE and lets the relayer compose. It is the drop-in
    if fully-offline metadata seeding proves impractical; see the PR notes.)"""
    base_url: str
    context_path: str = "/chain/signing-context"
    submit_path: str = "/chain/submit"
    extrinsic_field: str = "extrinsic_hex"


# A local signer produces the signed extrinsic hex WITHOUT sending keys anywhere:
#   sign_extrinsic(call, signer, context) -> "0x<signed-hex>"
LocalSigner = Callable[["Call", Any, dict], str]


def _http_get_json(url: str, *, timeout: float) -> dict:
    req = urllib.request.Request(url, method="GET", headers={"accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — operator-supplied relayer URL
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raise TransportError(f"relayer context GET {url} → HTTP {e.code}") from e
    except (urllib.error.URLError, OSError, TimeoutError) as e:
        raise TransportError(f"relayer context GET {url} unreachable: {e}") from e


def http_post_json(url: str, body: dict, *, timeout: float = DEFAULT_SUBMIT_TIMEOUT) -> "tuple[int, dict]":
    """POST a JSON body, returning (status, parsed). Shared with `ops/file-request.py` so its generic-ingress
    POST gets the SAME bounded-timeout handling (its old `urlopen` had NO timeout → could hang). A non-JSON
    error body is returned under `detail` (mirrors the old file-request behaviour)."""
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — operator-supplied URL
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        body_txt = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(body_txt)
        except (ValueError, TypeError):
            return e.code, {"detail": body_txt}


def submit_via_relayer(call: "Call", *, signer: Any, config: "RelayerConfig", sign_extrinsic: "LocalSigner",
                       address: "Optional[str]" = None, timeout: float = DEFAULT_SUBMIT_TIMEOUT,
                       http_get: "Optional[Callable[..., dict]]" = None,
                       http_post: "Optional[Callable[..., Any]]" = None) -> "SubmitResult":
    """Fetch the signing context, SIGN LOCALLY via `sign_extrinsic`, POST the signed hex to the relayer,
    and return the normalized receipt. `sign_extrinsic` is REQUIRED and is the ONLY thing that touches the
    key — this function itself never sees or transmits key material. `http_get`/`http_post` are injectable
    for tests; defaults hit the network with a bounded timeout."""
    get = http_get or (lambda url: _http_get_json(url, timeout=timeout))
    post = http_post or (lambda url, body: http_post_json(url, body, timeout=timeout))

    ctx_url = config.base_url.rstrip("/") + config.context_path
    if address:
        ctx_url += ("&" if "?" in ctx_url else "?") + "address=" + address
    context = get(ctx_url)

    signed_hex = sign_extrinsic(call, signer, context)
    if not isinstance(signed_hex, str) or not signed_hex.startswith("0x"):
        raise TransportError("local signer must return a '0x'-prefixed signed extrinsic hex")

    status, out = post(config.base_url.rstrip("/") + config.submit_path, {config.extrinsic_field: signed_hex})
    if status not in (200, 201, 202):
        raise TransportError(f"relayer submit → HTTP {status}: {out.get('detail') or out}")
    if out.get("success") is False:
        raise TransportError(f"relayer reported extrinsic failure: {out.get('error') or out}")
    return _result_from_receipt("relayer", out)


# ---------------------------------------------------------------------------------------------------------
# Local-signer helpers. Both sign LOCALLY (keys never leave); pick by what the environment can reach.
# ---------------------------------------------------------------------------------------------------------
def read_rpc_signer(read_rpc_url, *, connect_fn: "Optional[Callable[..., Any]]" = None) -> "LocalSigner":
    """RECOMMENDED, VERIFIABLE local signer for when a READ-only node RPC is reachable (public RPC, a
    read gateway) even though the WRITE RPC isn't: compose + sign over that read RPC with the PROVEN
    `MnembookClient.build_signed_extrinsic`, then the relayer only forwards the finished hex. The read RPC
    is used for metadata/nonce only — the signature is made locally with `signer`."""
    connect_fn = connect_fn or _default_connect

    def _sign(call: "Call", signer: Any, context: dict) -> str:
        client = connect_fn(read_rpc_url, auto_sign=True)
        return client.build_signed_extrinsic(call.module, call.call_function, call.params, signer,
                                             sudo=call.sudo, nonce=context.get("nonce"))
    return _sign


def offline_context_signer(*, offline_client_factory: "Optional[Callable[[dict], Any]]" = None) -> "LocalSigner":
    """Pure-OFFLINE local signer: build + sign from the relayer's signing-context alone (no reachable node),
    via `MnembookClient.build_signed_extrinsic`.

    !!! FLAG: fully-offline metadata seeding with the pinned substrate-interface is version-sensitive and is
    UNVERIFIED against a live relayer. Supply `offline_client_factory(context) -> MnembookClient` once the
    live `/chain/signing-context` output is pinned; until then this raises an actionable `TransportError` rather
    than silently producing a wrong signature. The PREPARE-path primitives (`prepare_signing_payload` /
    `submit_prepared`) are the substrate-1.x-friendly alternative — see `RelayerConfig`.)"""
    def _sign(call: "Call", signer: Any, context: dict) -> str:
        if offline_client_factory is None:
            raise TransportError(
                "offline signing needs a verified offline client seeded from the relayer's signing-context; "
                "no live relayer contract is pinned yet. Provide `offline_client_factory`, or use "
                "`read_rpc_signer(<reachable-read-rpc>)`, or inject your own `sign_extrinsic`.")
        client = offline_client_factory(context)
        return client.build_signed_extrinsic(call.module, call.call_function, call.params, signer,
                                             sudo=call.sudo, nonce=context.get("nonce"))
    return _sign


# ---------------------------------------------------------------------------------------------------------
# The orchestrator.
# ---------------------------------------------------------------------------------------------------------
def submit_extrinsic(call: "Call", *, signer: Any, rpc_url=None, relayer_url: "Optional[str]" = None,
                     relayer_config: "Optional[RelayerConfig]" = None,
                     sign_extrinsic: "Optional[LocalSigner]" = None, address: "Optional[str]" = None,
                     probe_timeout: float = DEFAULT_PROBE_TIMEOUT, timeout: float = DEFAULT_SUBMIT_TIMEOUT,
                     connect_fn: "Optional[Callable[..., Any]]" = None,
                     connect_probe: "Optional[Callable[[str, int, float], bool]]" = None,
                     http_get: "Optional[Callable[..., dict]]" = None,
                     http_post: "Optional[Callable[..., Any]]" = None) -> "SubmitResult":
    """Submit `call` over the best available path (see the module docstring):
      - `rpc_url` reachable (short-timeout probe) → direct RPC.
      - else `relayer_url` (or `relayer_config`)  → sign locally + relay.
      - both present ⇒ prefer the reachable RPC; neither usable ⇒ `TransportError`.

    All I/O seams (`connect_fn`, `connect_probe`, `http_get`, `http_post`, `sign_extrinsic`) are injectable
    so the whole decision tree is unit-testable with NO real network and NO key material on the wire."""
    if rpc_url and probe_reachable(rpc_url, timeout=probe_timeout, connect_probe=connect_probe):
        return submit_via_rpc(call, signer=signer, rpc_url=rpc_url, connect_fn=connect_fn)

    config = relayer_config or (RelayerConfig(base_url=relayer_url) if relayer_url else None)
    if config is not None:
        if sign_extrinsic is None:
            raise TransportError(
                "relayer path needs a local signer — pass `sign_extrinsic` (e.g. `read_rpc_signer(...)`). "
                "The key is used ONLY locally; only the signed payload is sent to the relayer.")
        return submit_via_relayer(call, signer=signer, config=config, sign_extrinsic=sign_extrinsic,
                                  address=address, timeout=timeout, http_get=http_get, http_post=http_post)

    if rpc_url:
        raise TransportError(
            f"RPC {rpc_url!r} is not reachable and no relayer was given — refusing to hang on the dead "
            "socket. Provide a relayer_url (and a local signer) to submit over HTTP.")
    raise TransportError("no submit path: pass rpc_url and/or relayer_url.")
