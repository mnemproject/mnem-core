"""RelayMnembook — a `MnembookClient`-compatible client with NO node connection.

An isolated operator (no local node, no GCP, no bucket creds) still needs to ANCHOR — advance a
channel's custodian-metadata root — to push a kilai fork back to its origin. Content already crosses
via the media GATEWAY (`content.gateway_backend`); the last direct-node dependency was the anchor's
`SubstrateInterface(MNEM_RPC)`. This closes that gap: every WRITE goes through the keyless chain-relay's
PREPARE path (the relay composes the call + reserves the nonce → the operator sr25519-signs the returned
`payload_hex` LOCALLY → the relay assembles + submits), and the anchor-path READS are served by the
relay's thin read endpoints. Keys NEVER leave the machine — only a signature crosses the wire.

WHY A SUBCLASS OF MnembookClient
    Every write helper (`update_custodian_metadata`, `update_custodian_metadata_with_arikuris`,
    `add_arikuri`, the commit-thread lock, `create_channel`, …) already funnels through
    `_submit` / `_submit_sudo_call`, with the exact param shaping, idempotency, approval gate and audit
    trail. We OVERRIDE only those two submit seams (compose+sign+submit-over-a-node → prepare+sign+submit-
    over-the-relay) and the handful of READS the anchor path needs; the rest is inherited verbatim, so a
    Stack cannot tell the difference. There is NO new crypto — the operator's own `Keypair.sign` produces
    the signature, exactly as the direct-node path does inside `create_signed_extrinsic`.

RELAY CONTRACT (the hosted chain relay; see also `mnembook.transport.RelayerConfig`)
    GET  /chain/signing-context[?address=]  -> {genesis, spec_version, transaction_version, metadata_hex,
                                                next_nonce?}
    GET  /chain/channel-metadata?channel=N  -> {channel, root_kuri}
    GET  /chain/commit-policy?channel=N      -> {policy}
    GET  /chain/functional-metadata?channel=N -> {channel, functional_metadata}                     (**)
    GET  /chain/commit-thread?channel=N      -> {channel, latest_commit_kuri, latest_commit_size}   (*)
    GET  /chain/book-channel?book=<uuid>     -> {book, channel}                                     (***)
    POST /chain/prepare          {module,call,params,address,sudo?,era?,tip?}
                                 -> {payload_hex, nonce, era, tip}
    POST /chain/submit-prepared  {module,call,params,address,signature,nonce,era?,tip?,sudo?}
                                 -> {success, block_hash, extrinsic_hash, block_number, events, error}
    Bearer: `Authorization: Bearer <token>` when a token is configured. "Keyless" here means the relay
    holds no CHAIN SIGNING KEY — it is NOT unauthenticated: EVERY endpoint (reads included) is bearer-
    gated for DDoS control. A remote operator authenticates with its OWN per-operator capability token
    (`content.relay_tokens`, minted by the custodian at seat time, delivered in Packet 2 + the sealed
    whoami); the raw master token is the custodian/brain path.

    (*) `/chain/commit-thread` is the ONE read the base contract does not yet expose but the anchor path
    needs (`channel_commit_head` + `channel_commit_size`, for the commit's `previous_commit_kuri` chain
    and its size delta). It is the same thin skin over `MnembookClient.channel_commit_head` /
    `channel_commit_size` that `/chain/channel-metadata` and `/chain/commit-policy` are over their reads.
    It must be exposed on the relay side.

    (**) `/chain/functional-metadata` is the CLONE's read. The anchor path never asked for it, so it was
    never exposed; `Stack.replicate_book` does (the published channel_config is an arikuri NOT reachable
    from root_kuri, so the tree walk cannot port it and the config kuri has to be read off the chain).
    Driven against a live deployment, a node-less `ops/kilai.py clone` died exactly there — the
    call after `channel_custodian_metadata` fell through `_NoNode`. Same thin skin over
    `MnembookClient.channel_functional_metadata` as the reads above. Adding it is enough: with it, a
    node-less clone completes (replicate → load → GitBook.init → checkout) with no further gap.

    (***) `/chain/book-channel` is the ROOM's read. A fulfilled grant names a book uuid and no channel,
    and an own-chain tenant keeps its node RPC in-VPC, so a relay-only operator had no way to find a
    newly granted book's channel: the room recorded `channel: null` and staging refused the book. Same
    thin skin over `MnembookClient.channel_for_book` (the chain's `BookUuidToChannel` map).

SCOPE
    A CLONE is now backed as well as an anchor. The Minimal / Content / Detailed tiers and the split-don't-lock oversized path are all backed (they
    use only batch writes + the exposed/added reads). The pre-v5 LEGACY LOCKED path is NOT — it needs the
    `has_arikuri` verify-before-CAS read the relay does not expose. On a v6 chain (`supports_batch_commit`
    True, the default) that path is never taken; if it ever is, `has_arikuri` fails LOUD rather than
    silently mis-attesting.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

from .client import _sig_hex, is_extension_signer

from .client import MODULE, ChainError, MnembookClient, _receipt_block_number

DEFAULT_TIMEOUT = 45.0


class _RelayReceipt:
    """A node-less stand-in for substrate's `ExtrinsicReceipt`, built from the relay's `_receipt_dict`
    JSON — so callers that read `is_success` / `triggered_events` / `extrinsic_hash` / `block_number`
    (via `_event_attr`, `_receipt_block_number`, `create_channel`, cloud_chain's seat audit) work
    unchanged against a relay-driven write."""

    def __init__(self, d: dict):
        self.is_success = bool(d.get("success"))
        self.error_message = d.get("error")
        self.block_hash = d.get("block_hash")
        self.extrinsic_hash = d.get("extrinsic_hash")
        self.block_number = d.get("block_number") or 0
        # mirror substrate-interface's shape: triggered_events[i].value = {event_id, attributes}
        self.triggered_events = [type("_Ev", (), {"value": e})() for e in (d.get("events") or [])]


class _NoNode:
    """The `_client` slot for a node-less client: ANY attribute access (an inherited read the relay
    does not back, e.g. `channel_actants`, `list_arikuris`) fails LOUD, naming the gap — never a
    silent wrong answer. The reads the anchor path DOES need are overridden below and never reach here."""

    def __getattr__(self, name: str) -> Any:
        raise ChainError(
            f"RelayMnembook holds no node connection, but a chain read ('{name}') was called that the "
            f"relay does not expose. Route it through an exposed relay endpoint or add one on the relay.")


class RelayMnembook(MnembookClient):
    def __init__(self, base_url: str, *, keypair: Any = None, token: Optional[str] = None,
                 supports_batch: bool = True, timeout: float = DEFAULT_TIMEOUT,
                 http_get: "Optional[Callable[[str], dict]]" = None,
                 http_post: "Optional[Callable[[str, dict], dict]]" = None,
                 auto_sign: bool = True, approver: Any = None, audit: Optional[list] = None):
        """`base_url` is the relay origin; `keypair` is the operator's default signer (each write may
        also be passed its own `signer`, which wins — matching how a Stack threads the signer per call).
        `token` sets the bearer header. `supports_batch` is the chain's call-34 capability (True on a
        current runtime — the relay exposes no metadata-pallet probe, so it is a declared flag).
        `http_get(url) -> dict` / `http_post(url, body) -> dict` are injectable so the whole write/read
        path is unit-testable with NO network and NO key on the wire."""
        super().__init__(_NoNode(), auto_sign=auto_sign, approver=approver, audit=audit)
        self._base = base_url.rstrip("/")
        self._keypair = keypair
        self._token = token
        self._supports_batch = bool(supports_batch)
        self._timeout = timeout
        self._http_get = http_get or self._default_get
        self._http_post = http_post or self._default_post

    # ---- HTTP seams (bearer-authed, bounded timeout; injectable for tests) ----
    def _headers(self) -> dict:
        h = {"accept": "application/json"}
        if self._token:
            h["Authorization"] = f"Bearer {self._token}"
        return h

    def _default_get(self, url: str) -> dict:  # pragma: no cover — network I/O (tests inject a fake)
        req = urllib.request.Request(url, method="GET", headers=self._headers())
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:  # noqa: S310 — operator relay URL
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise ChainError(f"relay GET {url} -> HTTP {e.code}") from e
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as e:
            raise ChainError(f"relay GET {url} failed: {e}") from e

    def _default_post(self, url: str, body: dict) -> dict:  # pragma: no cover — network I/O
        headers = {"content-type": "application/json", **self._headers()}
        req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as r:  # noqa: S310
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            txt = e.read().decode(errors="replace")
            try:
                detail = json.loads(txt)
            except (ValueError, TypeError):
                detail = {"detail": txt}
            raise ChainError(f"relay POST {url} -> HTTP {e.code}: {detail}") from e
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as e:
            raise ChainError(f"relay POST {url} failed: {e}") from e

    def _get(self, path: str, params: Optional[dict] = None) -> dict:
        url = self._base + path
        if params:
            from urllib.parse import urlencode
            url += "?" + urlencode({k: v for k, v in params.items() if v is not None})
        out = self._http_get(url)
        return out if isinstance(out, dict) else {}

    def _post(self, path: str, body: dict) -> dict:
        out = self._http_post(self._base + path, body)
        return out if isinstance(out, dict) else {}

    # ---- the write seam: PREPARE -> sign locally -> SUBMIT-PREPARED (overrides the node compose/sign) ----
    def _sign_payload(self, payload_hex: str, signer: Any) -> str:
        """sr25519-sign the relay's signature payload with the operator's key — the ONLY act that touches
        key material, done entirely locally. `Keypair.sign` handles the >256-byte blake2 pre-hash, so the
        raw `payload_hex` is signed directly. Returns a `0x`-prefixed signature hex."""
        sign = getattr(signer, "sign", None)
        if not callable(sign):
            raise ValueError("RelayMnembook signer must be an sr25519 Keypair (needs .sign)")
        sig = sign(payload_hex)
        if isinstance(sig, (bytes, bytearray)):
            return "0x" + sig.hex()
        s = str(sig)
        return s if s.startswith("0x") else "0x" + s

    def _relay_submit(self, module: str, call_function: str, params: dict, signer: Any, *,
                      sudo: bool) -> _RelayReceipt:
        address = getattr(signer, "ss58_address", None)
        if not address:
            raise ValueError(f"{call_function} signer has no ss58_address")
        prep = self._post("/chain/prepare", {"module": module, "call": call_function,
                                             "params": params, "address": address, "sudo": sudo})
        payload_hex = prep.get("payload_hex")
        if not payload_hex:
            raise ChainError(f"relay /chain/prepare returned no payload_hex for {call_function}: {prep}")
        if is_extension_signer(signer):
            # an identity held in a browser extension signs from the payload's fields (signPayload); the relay
            # offers them as `extension` (mnembook `prepare_signing_payload`) — an older relay does not
            fields = prep.get("extension")
            if not isinstance(fields, dict):
                raise ChainError(f"this archive's relay cannot ask a browser extension to sign {call_function} "
                                 f"({prep.get('extension_unavailable') or 'it is an older relay'}); a vault "
                                 "identity can, or the relay is updated")
            # cheap agreement checks before the person is asked: the fields must be for this address and the
            # nonce the relay reserved, immortal, no tip (the room then checks the signature against payload_hex)
            try:
                agree = (fields.get("address") == address and int(str(fields.get("nonce")), 16) == int(prep.get("nonce"))
                         and fields.get("era") == "0x00" and int(str(fields.get("tip", "0x0")), 16) == 0)
            except (TypeError, ValueError):
                agree = False
            if not agree:
                raise ChainError(f"the relay's signing fields for {call_function} do not match its payload; not asking "
                                 "the browser extension")
            sig = signer.sign_payload(bytes.fromhex(payload_hex[2:] if payload_hex.startswith("0x") else payload_hex),
                                      fields, what=call_function)
            signature = _sig_hex(sig)
        else:
            signature = self._sign_payload(payload_hex, signer)
        out = self._post("/chain/submit-prepared", {
            "module": module, "call": call_function, "params": params, "address": address,
            "signature": signature, "nonce": prep.get("nonce"), "era": prep.get("era"),
            "tip": prep.get("tip", 0), "sudo": sudo})
        receipt = _RelayReceipt(out)
        if not receipt.is_success:
            raise ChainError(receipt.error_message or f"{call_function} failed via relay")
        self._last_receipt = receipt
        return receipt

    def _gate(self, gate_name: str, params: dict, signer: Any) -> None:
        """The SAME approval gate + audit trail as `MnembookClient._submit` — a relay-driven write is
        never signed without the operator's decision in manual mode, and every signed call is audited."""
        if not self._auto_sign:
            if self._approver is None:
                raise ChainError(
                    f"manual signing mode but no approver wired — refusing to sign '{gate_name}'.")
            from .client import ApprovalDenied
            if not self._approver(gate_name, dict(params), signer):
                raise ApprovalDenied(f"operator did not approve signing '{gate_name}'")
        self.audit.append({"call": gate_name, "params": params,
                           "signer": getattr(signer, "ss58_address", None) or str(signer),
                           "mode": "auto" if self._auto_sign else "manual", "via": "relay"})

    def _submit(self, call_function: str, params: dict, signer: Any, *, module: str = MODULE) -> Any:
        signer = signer or self._keypair
        if signer is None:
            raise ValueError(f"{call_function} requires a signing keypair")
        self._gate(call_function, params, signer)
        return self._relay_submit(module, call_function, params, signer, sudo=False)

    def _submit_sudo_call(self, module: str, call_function: str, params: dict, signer: Any) -> Any:
        signer = signer or self._keypair
        if signer is None:
            raise ValueError(f"sudo({call_function}) requires a signing keypair")
        gate_name = (f"Sudo.sudo:{call_function}" if module == MODULE
                     else f"Sudo.sudo:{module}.{call_function}")
        self._gate(gate_name, params, signer)
        return self._relay_submit(module, call_function, params, signer, sudo=True)

    # ---- the reads the anchor path needs, served by the relay (no node) ----
    def genesis_hash(self) -> str:
        g = self._get("/chain/signing-context").get("genesis")
        if not g:
            raise ChainError("relay /chain/signing-context returned no genesis")
        return g

    def channel_custodian_metadata(self, channel_id: int) -> Optional[str]:
        d = self._get("/chain/channel-metadata", {"channel": channel_id})
        rk = d.get("root_kuri")
        return rk or None

    def channel_functional_metadata(self, channel_id: int) -> Optional[str]:
        """The channel's published config pointer, or None. A CLONE needs it: `Stack.replicate_book`
        threads the channel_config blob into the copy set (it is an arikuri NOT reachable from
        root_kuri, so the tree walk never ports it), and without this the clone's very first call after
        `channel_custodian_metadata` fell through `_NoNode` — the live node-less-clone failure."""
        d = self._get("/chain/functional-metadata", {"channel": channel_id})
        fm = d.get("functional_metadata")
        return fm or None

    def channel_commit_policy(self, channel_id: int) -> dict:
        d = self._get("/chain/commit-policy", {"channel": channel_id})
        pol = d.get("policy") if isinstance(d.get("policy"), dict) else d
        gran = pol.get("granularity") if isinstance(pol, dict) else None
        if isinstance(gran, dict) and len(gran) == 1:      # a fieldless enum rendered as {"AdHoc": None}
            gran = next(iter(gran))
        return {"granularity": gran or "AdHoc",
                "authorized_committer": pol.get("authorized_committer") if isinstance(pol, dict) else None,
                "max_anchor_lag": pol.get("max_anchor_lag") if isinstance(pol, dict) else None}

    def _commit_thread(self, channel_id: int) -> dict:
        return self._get("/chain/commit-thread", {"channel": channel_id})

    def channel_commit_head(self, channel_id: int) -> Optional[str]:
        lc = self._commit_thread(channel_id).get("latest_commit_kuri")
        return lc or None

    def channel_commit_size(self, channel_id: int) -> int:
        return int(self._commit_thread(channel_id).get("latest_commit_size") or 0)

    def channel_for_book(self, book_uuid: str) -> Optional[int]:
        """The channel a bookUUID is bound to, read off the chain's `BookUuidToChannel` map through the
        relay — or None when the book is not bound. A relay that does not serve the read (deployed before
        it existed) answers 404, which raises: an unknown channel is never reported as "unbound".

        The answer must be about the book that was asked: a reply naming another book is refused."""
        d = self._get("/chain/book-channel", {"book": book_uuid})
        echoed = d.get("book")
        if echoed is not None and echoed != book_uuid:
            raise ChainError(f"relay /chain/book-channel answered for {echoed!r}, not {book_uuid!r}")
        ch = d.get("channel")
        if ch in (None, 0, "", "0x"):
            return None
        return int(ch)

    def supports_batch_commit(self) -> bool:
        return self._supports_batch

    # ---- reads the relay does NOT expose: fail LOUD (never silently mis-attest) ----
    def has_arikuri(self, kuri: str, channel_id: int) -> bool:
        raise ChainError(
            "RelayMnembook does not back has_arikuri: the pre-v5 legacy LOCKED commit path "
            "(verify-before-CAS) is not supported over the relay. On a v6 chain "
            "(supports_batch_commit=True) it is never taken; if reached, add a relay read for it.")

    def _receipt_block_number(self, receipt: Any) -> int:  # parity with MnembookClient's staticmethod-ish use
        return _receipt_block_number(receipt)
