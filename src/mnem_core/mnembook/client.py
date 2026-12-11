"""mnembook client — channel lifecycle + arikuri (content) placement.

A **mnembook is a metarium channel**: content lives on it as **arikuris** (an arikuri is a
content hash = a kuri = the blake3 digest the `content` store produces). This client wraps the
exact metarium pallet surface (verified against the pallet source, module ``Metarium``):

  channel_added{ configurator }                         -> emits ChannelCreated(channel_id)   [custodian signs]
  node_added_to_channel_actant_set{ channel_id, actant_node }                    [channel.configurator signs]
  node_added_to_channel_listener_set{ channel_id, listener }                     [channel.configurator signs]
  node_removed_from_channel_actant_set{ channel_id, actant_node }               [channel.configurator signs]
  node_removed_from_channel_listener_set{ channel_id, listener }                 [channel.configurator signs]
  arikuri_added{ kuri: Vec<u8>, channel_id }            -> emits ArikuriCreated(channel_id, kuri) [actant signs]
  channel_metadata_updated{ channel_id, kuri: Vec<u8> }                                        [maker signs]
  storage: TotalChannels (u64), TotalArikuris(channel_id)->u64, Arikuris(channel_id, kuri)->info

Two ACL invariants the pallet enforces (both are easy to trip over when provisioning a new key):
  - a node added to a channel's actant/listener set MUST be a FUNDED member of the SCRIBE set, else
    `InvalidNode`;
  - `node_added_to_channel_actant_set` / `node_added_to_channel_listener_set` must be signed by the
    channel's CONFIGURATOR, else `CallForbidden`.
So a fresh agent key is made usable via `force_add_scribe` + `force_add_custodian` + `transfer` (funding)
before it touches a channel — see `Stack.provision_agent`.

Duck-typed over the substrate-interface client (``compose_call`` / ``create_signed_extrinsic`` /
``submit_extrinsic`` / ``query`` / ``query_map``) so it is unit-tested with a fake; ``connect()``
builds a live client lazily (``.[live]`` extra). The exact SCALE encoding of ``kuri`` and the
event-attribute shape should be confirmed against a live node.
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from collections import Counter
from contextlib import contextmanager
from typing import Any, Callable, Optional, Protocol, runtime_checkable

MODULE = "Metarium"
MAX_KURI_BYTES = 128  # pallet MaxKuriLength
MAX_ARIKURIS_PER_COMMIT = 2048  # pallet MaxArikurisPerCommit (v5) — one batch-commit extrinsic's cap
_log = logging.getLogger("mnembook.signing")


def _root_of(val: Any) -> Optional[str]:
    """`Channels[ch]` → the anchored root kuri (custodian metadata), or None."""
    if not isinstance(val, dict):
        return None
    cm = val.get("custodian_metadata")
    return _kuri_from_key(cm) if cm not in (None, "", "0x") else None


def _policy_of(val: Any) -> dict:
    """`Channels[ch]` → the version-compat commit policy — see `MnembookClient.channel_commit_policy`."""
    default = {"granularity": "AdHoc", "authorized_committer": None, "max_anchor_lag": None}
    if not isinstance(val, dict):
        return default
    pol = val.get("commit_policy")
    if isinstance(pol, dict):                      # v6: the struct verbatim
        gran = pol.get("granularity")
        # substrateinterface may render a fieldless enum as {"AdHoc": None} — normalize to the name
        if isinstance(gran, dict) and len(gran) == 1:
            gran = next(iter(gran))
        # A v6 struct that renders WITHOUT a readable granularity is malformed; default to Minimal
        # (fail CLOSED — no standalone add_arikuri) rather than AdHoc. The pre-v5/absent case below
        # still defaults to AdHoc (the legacy every-actant compat), but a v6 chain that DID carry the
        # struct should never silently open the most-permissive tier on an unreadable field.
        return {"granularity": gran or "Minimal",
                "authorized_committer": pol.get("authorized_committer"),
                "max_anchor_lag": pol.get("max_anchor_lag")}
    flag = val.get("adhoc_arikuri_allowed")        # v5: derive per the migration mapping
    if flag is not None:
        return {**default, "granularity": "AdHoc" if flag else "Minimal"}
    return default


def _head_of(val: Any) -> Optional[str]:
    """`ChannelCustodianMetadataCommitThreads[ch]` → the latest commit kuri, or None."""
    if not isinstance(val, dict):
        return None
    lc = val.get("latest_commit_kuri")
    return _kuri_from_key(lc) if lc not in (None, "", "0x") else None


def _size_of(val: Any) -> int:
    """`ChannelCustodianMetadataCommitThreads[ch]` → the latest commit's cumulative size, or 0."""
    if not isinstance(val, dict):
        return 0
    return int(val.get("latest_commit_size") or 0)




class ChainError(Exception):
    """A submitted extrinsic failed, or an expected event was absent."""


class ApprovalDenied(Exception):
    """A signing attempt was refused: manual signing mode is on and the operator did not approve it
    (or no approver is wired). Catch this to surface the decision back to the operator."""


# An approver decides whether to sign: (call_function, params, signer) -> bool. Return True to allow,
# False (or raise) to refuse. It must NOT mutate params. Used only in manual mode (auto_sign=False).
Approver = Callable[[str, dict, Any], bool]


@runtime_checkable
class SubstrateClient(Protocol):
    def compose_call(self, call_module: str, call_function: str, call_params: dict) -> Any: ...
    def create_signed_extrinsic(self, call: Any, keypair: Any) -> Any: ...
    def submit_extrinsic(self, extrinsic: Any, wait_for_inclusion: bool = True) -> Any: ...
    def query(self, module: str, storage_function: str, params: list) -> Any: ...
    def query_map(self, module: str, storage_function: str, params: list) -> Any: ...


def _kuri_arg(kuri: str) -> str:
    """The kuri (``<schema>://<hash>``, e.g. ``blake3://<hex>``) as the pallet's Kuri (``Vec<u8>``).

    We pass the kuri STRING verbatim — substrate-interface UTF-8-encodes it, byte-identical to
    the reference mnem app's on-chain arikuri (it composes ``{"kuri": kuri}`` with the same ``blake3://`` form), so
    the same content yields the same arikuri on the shared chain. The schema travels on-chain (the
    arikuri is self-describing). Bounded by MaxKuriLength."""
    if not isinstance(kuri, str) or "://" not in kuri or kuri.startswith("0x"):
        raise ChainError(f"kuri must be '<schema>://<hash>', got {kuri!r}")
    n = len(kuri.encode("utf-8"))
    if not 0 < n <= MAX_KURI_BYTES:
        raise ChainError(f"kuri must be 1..{MAX_KURI_BYTES} bytes, got {n}")
    return kuri


def _kuri_from_key(key: Any) -> str:
    """Decode a Kuri storage key back to the ``<schema>://<hash>`` kuri string. The on-chain value is
    a ``Vec<u8>`` = the UTF-8 of the kuri; substrate-interface may hand it back as a 0x-hex string,
    raw bytes, a byte list, or (already) the decoded string — normalize all of them."""
    val = getattr(key, "value", key)
    if isinstance(val, str):
        if not val.startswith("0x"):
            return val  # already the decoded kuri string
        raw = bytes.fromhex(val[2:])
    elif isinstance(val, (bytes, bytearray, list, tuple)):
        raw = bytes(val)
    else:
        return str(val)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.hex()  # tolerant: not valid UTF-8 (legacy raw-digest arikuri)


def _decode_utf8_value(val: Any) -> Optional[str]:
    """Decode a `BoundedVec<u8>` UTF-8 storage value (substrate-interface may hand it back as the decoded
    string, 0x-hex, raw bytes, or a byte list) — the shape `ChannelBookUuid`/`BookUuidToChannel` carry.
    None when empty/absent."""
    if val in (None, "", 0, "0x"):
        return None
    if isinstance(val, (bytes, bytearray, list, tuple)):
        return bytes(val).decode("utf-8", "ignore") or None
    s = str(val)
    if s.startswith("0x"):
        try:
            return bytes.fromhex(s[2:]).decode("utf-8", "ignore") or None
        except ValueError:
            return s
    return s


def _event_attr(receipt: Any, event_id: str) -> Optional[list]:
    """Return the attributes of the first event with this id on a receipt, else None.
    Tolerant of substrate-interface shapes: triggered_events[i].value = {event_id, attributes}."""
    for ev in getattr(receipt, "triggered_events", []) or []:
        v = getattr(ev, "value", ev)
        if isinstance(v, dict) and v.get("event_id") == event_id:
            attrs = v.get("attributes")
            if isinstance(attrs, (list, tuple)):
                return list(attrs)
            return [attrs]
    return None


def decode_kuri(value: Any) -> str:
    """Public alias of the kuri normalizer for EVENT-attribute decode (the block-digest handlers):
    the chain hands a kuri back as 0x-hex, raw bytes, a byte list, or the decoded string — this
    returns the `<schema>://<hash>` form for all of them."""
    return _kuri_from_key(value)


_ZERO_HASH = "0x" + "00" * 32  # placeholder T::Hash when a receipt carries no extrinsic hash (fakes)

# The metarium pallet HARD-REJECTS a duplicate arikuri (`ensure!(Arikuris::get(topic,kuri)==None,
# ArikuriAlreadyAdded)`). A crash-recovery re-drive re-files the SAME kuri (bytes were pinned at
# record time → same content-address), so an idempotent filer must read this specific error as
# "already on-chain" (the intended post-condition holds) rather than a failure — see `add_arikuri`.
_ARIKURI_ALREADY_ADDED = "ArikuriAlreadyAdded"

# A SHARED KEY'S NONCE LIVES IN THE POOL TOO. substrate-interface's `get_account_nonce` asks the runtime
# (`AccountNonceApi`), which answers from the account's nonce in the best block's STATE and never counts a transaction
# still waiting in the pool. `signing_lock` serialises one process, but a custodian key is shared by several
# services at once (e.g. several custodian services and an operator machine
# acting as custodian), so the next submit from ANOTHER process read N while N was pending and the pool refused it:
# `{'code': 1014, 'message': 'Priority is too low: …'}`.
# So every submit here stamps the nonce from `system_accountNextIndex`, which counts the ready pool, and a
# pool refusal for a nonce collision is re-signed with a FRESH nonce a bounded number of times.
#
# SAFE TO RE-SIGN because the refusal is the pool's, at submission: the extrinsic was never imported, so it
# cannot land later and the re-signed one cannot double-act. Nothing else is retried — a receipt that came
# back failed was INCLUDED, and a transport error after send may mean it landed (`_ReconnectingSubstrate`).
#
# NARROWED, NOT CLOSED. Two processes that read the same next index before either submits still race; the
# loser is refused (re-signed here) unless its priority is HIGHER, in which case it USURPS the pending one and
# the usurped submit waits out the socket timeout (substrate-interface's result handler ignores `usurped`) —
# not retried. And `system_accountNextIndex` counts only the QUERIED node's pool, so writers on different RPC
# nodes see each other's pending txs only once gossip carries them.
#
# AND IT CHANGES WHAT A RE-RUN MEANS. A tool re-run while its OWN earlier tx is still pending used to collide
# with it (1014) and fail; now it signs past it at N+1, so BOTH can land. A caller that re-runs after a failure
# whose tx may still be in flight must look at the chain first (`ops/service-spec.py` says so in NOT ANCHORED).
POOL_COLLISION_RETRIES = 4                  # re-signs after the first refusal (5 submits at most)
EXTENSION_COLLISION_RETRIES = 1             # for a signer in a browser extension: each re-sign is another popup


def _sig_hex(sig: Any) -> str:
    """A signature as `0x`-hex, whatever form a signer returned it in (bytes, hex with or without `0x`)."""
    if isinstance(sig, (bytes, bytearray)):
        return "0x" + bytes(sig).hex()
    s = str(sig)
    return s if s.startswith("0x") else "0x" + s


def _park_if_parking(signer: Any, module: str, call_function: str, params: dict, *, sudo: bool) -> None:
    """A PARKING signer (decision 11: `custodian_toolbox.sudo_acts.ParkingSigner`, which has `park`) is handed the
    call spec before any approval gate or compose, and parks it for the Archivist (it raises `SudoParked`, or
    refuses a call it may not park). Any other signer: nothing happens here."""
    park = getattr(signer, "park", None)
    if callable(park):
        park(module, call_function, dict(params), sudo=sudo)
        raise RuntimeError(f"{module}.{call_function}: the parking signer neither parked nor refused it")  # noqa: TRY004


def is_extension_signer(signer: Any) -> bool:
    """A signer whose key is in a browser extension (it signs extrinsics with `sign_payload`, never raw)."""
    return callable(getattr(signer, "sign_payload", None))
_POOL_RETRY_BACKOFF_S = 0.5                 # × attempt — lets the competing tx reach the ready pool
_sleep = None                               # tests swap in a no-op; None → time.sleep


def _pool_collision(exc: BaseException) -> bool:
    """True when `exc` is the node's transaction pool REFUSING an extrinsic over its nonce: 1014 ("Priority is
    too low" — another tx with this nonce is pending) or 1010 with an outdated/stale nonce (that nonce was
    used meanwhile). substrate-interface raises `SubstrateRequestException(<the JSON-RPC error dict>)`; a
    string form is matched too, so a wrapper that re-raised it as text still counts."""
    err = exc.args[0] if getattr(exc, "args", None) else None
    if isinstance(err, dict):
        code = err.get("code")
        text = f"{err.get('message', '')} {err.get('data', '')}"
    else:
        text = str(exc)
        m = re.search(r"""['"]code['"]\s*:\s*(-?\d+)""", text)
        code = int(m.group(1)) if m else None
    low = text.lower()
    if code == 1014 or "priority is too low" in low:
        return True
    return code == 1010 and ("outdated" in low or "stale" in low)


def _receipt_block_number(receipt: Any) -> int:
    """The block number a receipt landed in (stored as commit metadata; not validated on-chain)."""
    try:
        n = getattr(receipt, "block_number", None)
        return int(n) if n is not None else 0
    except Exception:  # noqa: BLE001 — block_number can lazily query + fail; it's only stored metadata
        return 0


_SIGNING_LOCKS: "dict[str, threading.Lock]" = {}
_SIGNING_LOCKS_GUARD = threading.Lock()


class _PinState:
    """The pinned runtime's bookkeeping, kept ON THE CONNECTION rather than on a `MnembookClient`.

    Several clients wrap one connection (a clone's, the committer's), and the runtime they would reload
    is the connection's: freshness kept per wrapper made the second one re-check a runtime the first had
    loaded a second earlier. Nesting depth, the blocks trusted to have run it and the genesis hash are
    the connection's too."""

    __slots__ = ("lock", "depth", "loaded_at", "trusted", "genesis")

    def __init__(self):
        self.lock = threading.RLock()        # guards entry and exit, never a pin's body
        self.depth = 0
        self.loaded_at = 0.0
        self.trusted: set = set()            # blocks whose runtime is provably the pinned one
        self.genesis: Optional[str] = None


_PIN_GUARD = threading.Lock()


def signing_lock(signer: Any) -> threading.Lock:
    """The lock that serialises EVERY extrinsic signed by one key, process-wide.

    An account's nonce is read from the node at signing time (`create_signed_extrinsic`), so two threads
    signing with the same key both read N, both sign N, and the node accepts one and rejects the other
    ("Priority is too low" / an outdated transaction). The rejection is a TRANSPORT fault, not a CAS
    staleness or a lock contention, so the anchor paths' rebase loops do not catch it — the losing write
    simply fails. For example, two governance asks submitted in quick succession by one
    key: only one lands.

    Serialising is sufficient BECAUSE every submit here waits for inclusion: by the time the next thread
    composes, its nonce read sees the previous transaction. It is per PROCESS and per KEY — two processes
    sharing one key still race (a multi-process deployment should serialise per key, e.g. concurrency 1) —
    which is why
    the nonce counts the POOL (`system_accountNextIndex`) and a pool refusal is re-signed with a fresh one
    (`_sign_and_submit`) — and two different keys never queue behind each other.

    DELIBERATELY NOT RE-ENTRANT. A nested submit on one thread — anything that re-enters this client from
    inside `submit_extrinsic` — would read the nonce the outer call has already signed with and not yet
    had included, which is precisely the collision this exists to prevent. So re-entry deadlocks rather
    than silently producing the collision: an `RLock` here would permit exactly the bug. If a caller ever
    deadlocks on this, the fault is the re-entry, not the lock. (One test simulated a concurrent writer
    by re-entering from a CAS hook while signing with the SAME key; a concurrent writer is a different
    writer and now signs as one — `test_rebase_on_concurrent_writer_both_survive`.)"""
    key = getattr(signer, "ss58_address", None) or str(signer)
    with _SIGNING_LOCKS_GUARD:
        lock = _SIGNING_LOCKS.get(key)
        if lock is None:
            lock = _SIGNING_LOCKS[key] = threading.Lock()
    return lock


def _zero_size_extension(metadata: Any, name: str) -> bool:
    """Whether the runtime's signed extension `name` encodes to nothing: both its `extrinsic` (extra) and its
    `additional_signed` types are zero-size in the metadata's own type registry. False when that cannot be
    proven (no registry, an unknown type, anything carrying a field), so an unproven extension stays refused."""
    try:
        ext = (metadata.get_signed_extensions() or {}).get(name) or {}
        types = {t["id"]: t["type"] for t in metadata.portable_registry.value["types"]}
    except Exception:  # noqa: BLE001 — no registry to read: not proven
        return False

    def tid(ref) -> Optional[int]:
        if isinstance(ref, int):
            return ref
        if isinstance(ref, str) and ref.startswith("scale_info::") and ref[len("scale_info::"):].isdigit():
            return int(ref[len("scale_info::"):])
        return None

    def zero(i: Optional[int], depth: int = 0) -> bool:
        if i is None or depth > 16 or i not in types:
            return False
        d = types[i].get("def") or {}
        if "composite" in d:
            return all(zero(f.get("type"), depth + 1) for f in (d["composite"] or {}).get("fields") or [])
        if "tuple" in d:
            return all(zero(e, depth + 1) for e in d["tuple"] or [])
        if "array" in d:
            arr = d["array"] or {}
            return arr.get("len") == 0 or zero(arr.get("type"), depth + 1)
        return False

    for part in ("extrinsic", "additional_signed"):
        if part not in ext or not zero(tid(ext.get(part))):
            return False
    return True


class ExtrinsicNotSent(ChainError):
    """`submit_prepared(..., split_errors=True)`: the extrinsic could not be assembled, so nothing was broadcast."""


class ExtrinsicSentUnread(ChainError):
    """`submit_prepared(..., split_errors=True)`: the node took the extrinsic, but its receipt (events, success)
    could not be read. It may be in a block: the caller must check the chain, never treat it as refused.
    `extrinsic_hash` is the hash, when known."""

    def __init__(self, message: str, extrinsic_hash: Optional[str] = None):
        super().__init__(message)
        self.extrinsic_hash = extrinsic_hash


class ExtensionPayloadUnavailable(ChainError):
    """The signing payload cannot be offered to a browser extension's `signPayload` (a mortal era, an unknown
    signed extension, no metadata): the caller signs another way or refuses."""


class SeatRefused(ValueError):
    """An actant seat the installed `actant_guard` refused (a department machine is never a namespace actant)."""


class MnembookClient:
    def close(self) -> None:
        """Close the underlying connection (its websocket), best-effort. A long-lived holder that
        re-dials (the chain watcher's listener) calls this on the connection it is abandoning, so the old
        socket — and any subscription riding it — does not linger on the node until garbage collection."""
        close = getattr(self._client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001 — a half-dead socket may refuse; nothing to recover
                pass

    def __init__(self, client: SubstrateClient, *, approver: "Optional[Approver]" = None,
                 auto_sign: bool = True, audit: Optional[list] = None):
        """`approver` + `auto_sign` set the SIGNING MODE for every extrinsic this client submits:
        - **auto mode** (`auto_sign=True`, the default for the bare class so unit tests / existing callers
          are unaffected): sign without per-extrinsic approval. The live `connect()` entry point flips this
          to manual by default.
        - **manual mode** (`auto_sign=False`): before signing, call `approver(call, params, signer)` — if it
          returns falsy (or there is no approver) raise `ApprovalDenied`. This is the code-level tripwire so
          the operator's key never signs without an explicit decision.
        Either way every signed extrinsic is appended to `audit` (an in-memory list) + logged — an audit
        trail of exactly what was signed, by which key."""
        self._client = client
        self._approver = approver
        self._auto_sign = auto_sign
        self._supports_batch_commit: Optional[bool] = None   # cached v5 feature probe
        self.audit: list = audit if audit is not None else []
        # O18 gap 3: `actant_guard(channel_id, address) -> Optional[str]` (a reason refuses). EVERY actant seat any
        # caller adds ends in `add_actant` below, so this is the one place a department machine is kept off a
        # namespace channel whatever path asked. None (the default) checks nothing.
        self.actant_guard: Optional[Callable[[int, str], Optional[str]]] = None

    def set_signing_mode(self, *, auto_sign: bool, approver: "Optional[Approver]" = None) -> None:
        """Switch this client between auto and manual signing at runtime (e.g. the operator toggles modes)."""
        self._auto_sign = auto_sign
        if approver is not None or not auto_sign:
            self._approver = approver

    # ---- the one-decision seam (operator approval for a multi-extrinsic set) ----
    def present_decision(self, gate_name: str, params: dict, signer: Any) -> None:
        """Present a MULTI-extrinsic operation (e.g. a kilai ANCHOR: lock + N×arikuri + CAS) as ONE
        reviewed decision. Manual mode: the wired approver sees the whole plan once, under
        `gate_name` (e.g. `vcs:commit`), with the extrinsic set spelled out in `params`; a refusal
        raises `ApprovalDenied` before anything touches the chain. Auto mode: allowed without a
        prompt — auto mode IS the operator's standing decision (the decision_policy precedent:
        pre-authorization is an explicit governance choice, never a per-call bypass) — but the
        decision is recorded in the audit trail either way. Signs nothing itself; pair with
        `approved_set(...)` so the covered extrinsics don't re-prompt one by one."""
        if not self._auto_sign:
            if self._approver is None:
                raise ApprovalDenied(
                    f"manual signing mode but no approver wired — refusing '{gate_name}'.")
            if not self._approver(gate_name, dict(params), signer):
                raise ApprovalDenied(f"operator did not approve '{gate_name}'")
        rec = {"call": gate_name, "params": params,
               "signer": getattr(signer, "ss58_address", None) or str(signer),
               "mode": "auto" if self._auto_sign else "manual", "decision": True}
        self.audit.append(rec)
        _log.info("decision[%s] %s by %s", rec["mode"], gate_name, rec["signer"])

    @contextmanager
    def approved_set(self, calls: "list[str]"):
        """Execute an already-`present_decision`ed extrinsic SET without per-extrinsic re-prompts:
        a leashed, one-shot allowance for EXACTLY the named call functions (a multiset — each name
        is consumable as many times as it appears, e.g. `["arikuri_added"] * n`). Anything OUTSIDE
        the allowance falls through to the ordinary approver — the leash cannot cover a stray call.
        Auto mode: a no-op. The previous approver is always restored; the unused budget dies with
        the scope (nothing standing survives — the decision_policy leash rule)."""
        if self._auto_sign:
            yield
            return
        prior = self._approver
        budget = Counter(calls)

        def scoped(call_function: str, params: dict, signer: Any) -> bool:
            if budget[call_function] > 0:
                budget[call_function] -= 1
                return True
            return bool(prior(call_function, params, signer)) if prior is not None else False

        self._approver = scoped
        try:
            yield
        finally:
            self._approver = prior

    # ---- writes ----
    def _ensure_live(self) -> None:
        """Reconnect a STALE websocket BEFORE compose/sign. `compose_call` / `create_signed_extrinsic`
        make internal reads on the INNER substrate object (`get_chain_head`, `rpc_request`) that bypass
        `_ReconnectingSubstrate`'s read-reconnect wrapper — so a socket idle-dropped between actions
        surfaces as `BrokenPipeError` deep inside `compose_call`, with no recovery, and wedges every
        subsequent action on a warm instance. A wrapped liveness read here rebuilds the connection first
        (`get_chain_head` is in `_RETRY_READS`, so it reconnects the inner on failure); the following
        compose+sign+submit then bind to the fresh socket. No-op for a bare/fake client (no
        `get_chain_head`) and cheap for a healthy one (one head read). Never raises — a probe failure
        must not mask the real submit error."""
        probe = getattr(self._client, "get_chain_head", None)
        if not callable(probe):
            return
        try:
            probe()
        except Exception:  # noqa: BLE001 — the compose/submit below surfaces the real error if still dead
            pass

    def _submit(self, call_function: str, params: dict, signer: Any, *, module: str = MODULE) -> Any:
        if signer is None:
            raise ValueError(f"{call_function} requires a signing keypair")
        _park_if_parking(signer, module, call_function, params, sudo=False)
        # SIGNING GATE — in manual mode every extrinsic needs an explicit approval before the key signs.
        if not self._auto_sign:
            if self._approver is None:
                raise ApprovalDenied(
                    f"manual signing mode but no approver wired — refusing to sign '{call_function}'. "
                    "Wire an approver, or enable auto mode (auto_sign=True).")
            if not self._approver(call_function, dict(params), signer):
                raise ApprovalDenied(f"operator did not approve signing '{call_function}'")
        # audit trail (address only — never the seed) of every extrinsic we sign
        rec = {"call": call_function, "module": module, "params": params,
               "signer": getattr(signer, "ss58_address", None) or str(signer),
               "mode": "auto" if self._auto_sign else "manual"}
        self.audit.append(rec)
        _log.info("sign[%s] %s.%s by %s", rec["mode"], module, call_function, rec["signer"])
        # ONE EXTRINSIC IN FLIGHT PER KEY in this process (`signing_lock`); the nonce counts the pool, for the
        # other processes sharing the key (`_sign_and_submit`).
        with signing_lock(signer):
            self._ensure_live()                    # heal a stale ws before compose (see _ensure_live)
            with self.pinned_runtime():            # compose + sign reuse the loaded runtime, not 2×3 RPCs
                call = self._client.compose_call(module, call_function, params)
                receipt = self._sign_and_submit(call, signer, call_function)
                # THE INCLUSION BLOCK RAN THE PINNED RUNTIME: the extrinsic was signed with its spec
                # version and a block applies an upgrade only from the next one, so decoding that block's
                # events needs no header + runtime-version round trip.
                included = getattr(receipt, "block_hash", None)
                _inner, pin = self._pin_state()
                if included and pin is not None:
                    if len(pin.trusted) >= 64:           # bounded: a pin held open across many submits
                        pin.trusted.clear()
                    pin.trusted.add(included)
                ok = bool(getattr(receipt, "is_success", False))
                failure = None if ok else (getattr(receipt, "error_message", None) or f"{call_function} failed")
        if not ok:
            raise ChainError(failure)
        self._last_receipt = receipt   # so callers of void methods (add_actant/create_channel) can still
        #                                capture the tx hash for an on-chain↔book audit (see cloud_chain).
        return receipt

    def _pool_nonce(self, address: Optional[str]) -> Optional[int]:
        """The next nonce for `address` COUNTING THE POOL — `system_accountNextIndex`. None when it cannot be
        asked (a chain double with no `rpc_request`, a signer with no address — a test's bare string — or a
        node that answered no result): the client then reads the nonce itself, as before. A raising read
        propagates (it is a retry-wrapped read on a live client, so a stale socket reconnects once first)."""
        rpc = getattr(self._client, "rpc_request", None)
        if not address or not callable(rpc):
            return None
        res = rpc("system_accountNextIndex", [address])
        val = res.get("result") if isinstance(res, dict) else None
        return int(val) if val is not None else None

    def _sign_and_submit(self, call: Any, signer: Any, label: str) -> Any:
        """Sign `call` with a pool-aware nonce and submit it, waiting for inclusion; re-sign with a FRESH nonce
        when the pool refuses it for a nonce collision (`_pool_collision`), at most `POOL_COLLISION_RETRIES`
        times. Called under `signing_lock(signer)`. The approval gate ran once, before: a re-sign is the SAME
        approved call, never a new decision. Returns the receipt; every other error propagates untouched."""
        attempt = 0
        while True:
            nonce = self._pool_nonce(getattr(signer, "ss58_address", None))
            if is_extension_signer(signer):
                ext = self._extension_signed(call, signer, nonce, label)
            else:
                kwargs = {"nonce": nonce} if nonce is not None else {}
                ext = self._client.create_signed_extrinsic(call=call, keypair=signer, **kwargs)
            try:
                return self._client.submit_extrinsic(ext, wait_for_inclusion=True)
            except Exception as exc:  # noqa: BLE001 — only a pool nonce refusal is retried; re-raised otherwise
                limit = EXTENSION_COLLISION_RETRIES if is_extension_signer(signer) else POOL_COLLISION_RETRIES
                if not _pool_collision(exc) or attempt >= limit:
                    raise
                attempt += 1
                _log.warning("pool refused %s by %s at nonce %s (%s) — re-signing with a fresh nonce "
                             "(%d/%d)", label, getattr(signer, "ss58_address", None) or str(signer), nonce,
                             exc, attempt, POOL_COLLISION_RETRIES)
                (_sleep or time.sleep)(_POOL_RETRY_BACKOFF_S * attempt)

    def _extension_signed(self, call: Any, signer: Any, nonce: Optional[int], label: str) -> Any:
        """The extrinsic for `call`, signed by an identity held in a BROWSER EXTENSION (a signer with
        `sign_payload(payload_bytes, payload_json, what=)`, e.g. the Reading Room's `BrowserSigner`): an extension
        signs an extrinsic only through `signPayload`, from the payload's fields (`extension_payload`); its raw
        signing wraps bytes in `<Bytes>…</Bytes>`, which the chain rejects. The signer is handed the payload's
        exact bytes as well, so it can check the extension signed THEM before anything is submitted."""
        from substrateinterface import Keypair  # noqa: PLC0415 — live only
        address = signer.ss58_address
        if nonce is None:
            nonce = self.account_next_index(address)
        fields = self.extension_payload(call, address, nonce=nonce)   # raises ExtensionPayloadUnavailable first
        payload = self._client.generate_signature_payload(call=call, nonce=nonce)
        raw = bytes.fromhex(payload.to_hex()[2:])
        sig = signer.sign_payload(raw, fields, what=label)
        # the person may have taken minutes in the popup: a websocket idle that long may be gone, and nothing has
        # been sent yet, so it is checked (and redialled) now rather than wasting the approval on a dead socket
        self._ensure_live()
        return self._client.create_signed_extrinsic(call=call, keypair=Keypair(ss58_address=address), nonce=nonce,
                                                    signature=_sig_hex(sig))

    def _submit_sudo(self, call_function: str, params: dict, signer: Any) -> Any:
        """Submit a Root-origin **Metarium** call wrapped in `Sudo.sudo(...)` — `signer` must be the SUDO key.
        Delegates to `_submit_sudo_call` with the Metarium module; the gate the operator sees stays
        `Sudo.sudo:<call_function>` (byte-identical for every existing caller)."""
        return self._submit_sudo_call(MODULE, call_function, params, signer)

    def _submit_sudo_call(self, module: str, call_function: str, params: dict, signer: Any) -> Any:
        """Submit a Root-origin call on ANY pallet `module`, wrapped in `Sudo.sudo(...)` — `signer` must be the
        SUDO key. Goes through the SAME approval gate + audit as a normal extrinsic, so a sudo act is never
        auto-fired without the operator's explicit decision in manual mode. The Metarium path keeps the gate
        name `Sudo.sudo:<call_function>` (unchanged); a non-Metarium module qualifies it as
        `Sudo.sudo:<module>.<call_function>` (e.g. `Sudo.sudo:ValidatorSet.add_validator`)."""
        if signer is None:
            raise ValueError(f"sudo({call_function}) requires a signing keypair")
        _park_if_parking(signer, module, call_function, params, sudo=True)
        gate_name = f"Sudo.sudo:{call_function}" if module == MODULE else f"Sudo.sudo:{module}.{call_function}"
        if not self._auto_sign:
            if self._approver is None:
                raise ApprovalDenied(f"manual signing mode but no approver wired — refusing '{gate_name}'.")
            if not self._approver(gate_name, dict(params), signer):
                raise ApprovalDenied(f"operator did not approve signing '{gate_name}'")
        rec = {"call": gate_name, "params": params,
               "signer": getattr(signer, "ss58_address", None) or str(signer),
               "mode": "auto" if self._auto_sign else "manual"}
        self.audit.append(rec)
        _log.info("sign[%s] %s by %s", rec["mode"], gate_name, rec["signer"])
        # ONE EXTRINSIC IN FLIGHT PER KEY — the same nonce discipline as `_submit`.
        with signing_lock(signer):
            self._ensure_live()                    # heal a stale ws before compose (see _ensure_live)
            inner = self._client.compose_call(module, call_function, params)
            call = self._client.compose_call("Sudo", "sudo", {"call": inner})
            receipt = self._sign_and_submit(call, signer, gate_name)
        if not bool(getattr(receipt, "is_success", False)):
            raise ChainError(getattr(receipt, "error_message", None) or f"{gate_name} failed")
        return receipt

    @property
    def last_receipt(self) -> Any:
        """The receipt of the most recent successful extrinsic (tx hash + block). Lets callers of
        the void/int-returning methods (add_actant, create_channel) still capture the on-chain proof
        for an on-chain↔book audit (cloud_chain). None before any write this session."""
        return getattr(self, "_last_receipt", None)

    def create_channel(self, configurator: str, *, signer: Any) -> int:
        """Custodian/scribe creates a channel (mnembook); returns the new channel id from
        the ChannelCreated event."""
        receipt = self._submit("channel_added", {"configurator": configurator}, signer)
        attrs = _event_attr(receipt, "ChannelCreated")
        if not attrs:
            raise ChainError("channel_added did not emit ChannelCreated")
        return int(attrs[0])

    # ---- namespaces (Metarium runtime spec 108; docs/namespaces-and-channel-pool-plan.md §5) ----
    #
    # A namespace is a channel that holds channels. Its ACTANTS are its admins and govern every channel below
    # it, recursively (seats, configurator, pause, placement within their subtree, seal). The chain enforces
    # the rules; these methods only submit and read. On a pre-108 chain the calls do not exist — check
    # `supports_namespaces()` first; the reads answer as "no namespaces" rather than raise.

    def create_channel_under(self, parent: int, configurator: str, *, signer: Any) -> int:
        """Create a channel directly under namespace `parent` (`channel_added_under`, call 39). The signer needs
        the right to place there (the parent's custodian, configurator, admins, or a governor above it); the
        new channel's custodian and maker are the parent's custodian. Returns the new channel id."""
        receipt = self._submit("channel_added_under",
                               {"parent": int(parent), "configurator": configurator}, signer)
        attrs = _event_attr(receipt, "ChannelCreated")
        if not attrs:
            raise ChainError("channel_added_under did not emit ChannelCreated")
        return int(attrs[0])

    def mark_namespace(self, channel_id: int, is_namespace: bool = True, *, signer: Any) -> Any:
        """Mark (or unmark) a channel as a namespace (`channel_namespace_marked`, call 36). By the chain's
        custodian node that is its custodian, or a governor above it."""
        return self._submit("channel_namespace_marked",
                            {"channel_id": int(channel_id), "is_namespace": bool(is_namespace)}, signer)

    def set_channel_parent(self, channel_id: int, parent: "Optional[int]", *, signer: Any) -> Any:
        """Place a childless channel under namespace `parent`, or (None) back at the root
        (`channel_parent_set`, call 37). Only the chain custodian may take a channel to the root; a governor
        moves channels only within the subtree it governs."""
        return self._submit("channel_parent_set",
                            {"channel_id": int(channel_id),
                             "parent": None if parent is None else int(parent)}, signer)

    def set_channel_sealed(self, channel_id: int, sealed: bool, *, signer: Any) -> Any:
        """Seal (or unseal) a channel (`channel_sealed_set`, call 38): it inherits governance but not
        membership. The flag is the chain's record; seating and the index honour it off chain."""
        return self._submit("channel_sealed_set",
                            {"channel_id": int(channel_id), "sealed": bool(sealed)}, signer)

    def supports_namespaces(self) -> bool:
        """Does this chain's runtime carry namespaces (spec >= 108)? Answered from the runtime METADATA
        (`get_metadata_storage_function`), never by querying a storage that may not exist: on a pre-108
        chain such a query raises, and `query` is a retried read — each miss would reconnect the websocket.

        The lookup is itself a retried read (`_RETRY_READS`): it runs `init_runtime`, which talks to the
        node. A YES is CACHED per loaded runtime version (an upgrade asks again); a NO is never cached, so an
        upgrade to 108 is seen on the next read; a client that exposes no version is asked every time."""
        version = getattr(self._client, "runtime_version", None)
        cached = getattr(self, "_ns_support", None)
        if version is not None and cached is not None and cached[0] == version:
            return cached[1]
        lookup = getattr(self._client, "get_metadata_storage_function", None)
        if lookup is None:
            raise ChainError("the substrate client cannot read runtime metadata, so namespace support is unknown")
        answer = lookup(MODULE, "NamespaceChannels") is not None
        version = getattr(self._client, "runtime_version", None)   # init_runtime may have just loaded it
        if version is not None and answer:
            # only a YES is cached: a cached "no" would hide an upgrade to 108 from a client that makes no
            # other read; asking again costs one lookup per read on a pre-108 chain, and nothing more
            self._ns_support = (version, answer)
        return answer

    def _ns_query(self, storage: str, channel_id: int, default: Any, *, checked: bool = False) -> Any:
        """One namespace storage read. A pre-108 chain answers `default` (there are no namespaces there);
        ANY other failure — a dropped socket, a timeout, a decode error — RAISES. A read that cannot be
        made must never pass for "not a namespace" / "not sealed": seating decisions rest on these.
        `checked=True`: the caller already asked `supports_namespaces()` (a walk asks once, not per step)."""
        if not checked and not self.supports_namespaces():
            return default
        res = self._client.query(MODULE, storage, [int(channel_id)])
        val = getattr(res, "value", res)
        return default if val is None else val

    def is_namespace(self, channel_id: int) -> bool:
        return bool(self._ns_query("NamespaceChannels", channel_id, False))

    def channel_parent(self, channel_id: int) -> "Optional[int]":
        """The namespace channel this channel sits under, or None at the root (or on a pre-108 chain)."""
        v = self._ns_query("ChannelParent", channel_id, None)
        return int(v) if v is not None else None

    def namespace_child_count(self, channel_id: int) -> int:
        return int(self._ns_query("NamespaceChildCount", channel_id, 0) or 0)

    def is_sealed(self, channel_id: int) -> bool:
        return bool(self._ns_query("ChannelSealed", channel_id, False))

    def namespace_ancestors(self, channel_id: int, limit: int = 8) -> "list[int]":
        """The channel's ancestor namespaces, nearest first (the chain keeps depth <= 8). A failed read
        raises; it never returns a shorter list."""
        out: list = []
        if not self.supports_namespaces():                  # asked ONCE for the whole walk
            return out
        cur = int(channel_id)
        while len(out) < limit:
            v = self._ns_query("ChannelParent", cur, None, checked=True)
            if v is None:
                break
            out.append(int(v))
            cur = int(v)
        return out

    def is_never_anchored(self, channel_id: int) -> bool:
        """The channel-pool test (plan §7): has this channel NEVER held anything? It must EXIST (a missing
        channel raises — "never anchored" is not an answer about nothing), have no custodian-metadata root
        and no root history, and carry no arikuris at all (an AdHoc channel can hold standalone arikuris
        while its root is still unset, and those pointers would survive a reuse)."""
        res = self._client.query(MODULE, "Channels", [int(channel_id)])
        row = getattr(res, "value", res)
        if not isinstance(row, dict):
            raise ChainError(f"channel {channel_id} does not exist")
        if _root_of(row) is not None or (row.get("historical_custodian_metadata") or []):
            return False
        total = self._client.query(MODULE, "TotalArikuris", [int(channel_id)])
        return int(getattr(total, "value", total) or 0) == 0

    def add_actant(self, channel_id: int, actant: str, *, signer: Any) -> Any:
        """Grant `actant` write on the channel. Returns the receipt (tx hash + block) — callers that need
        the on-chain proof (e.g. cloud_chain's seat audit) read `receipt.extrinsic_hash`.
        Raises `SeatRefused` when the installed `actant_guard` refuses; a guard that itself raises refuses too."""
        if self.actant_guard is not None:
            try:
                why = self.actant_guard(int(channel_id), actant)
            except Exception as exc:  # noqa: BLE001 — a guard that cannot answer has not cleared the seat
                why = f"the seat guard could not answer ({type(exc).__name__})"
            if why:
                raise SeatRefused(why)
        return self._submit("node_added_to_channel_actant_set",
                            {"channel_id": channel_id, "actant_node": actant}, signer)

    def add_listener(self, channel_id: int, listener: str, *, signer: Any) -> Any:
        """Grant `listener` read on the channel. Returns the receipt (tx hash + block)."""
        return self._submit("node_added_to_channel_listener_set",
                            {"channel_id": channel_id, "listener": listener}, signer)

    def remove_actant(self, channel_id: int, actant: str, *, signer: Any) -> Any:
        """Take `actant` out of the channel's write set (`node_removed_from_channel_actant_set`, signed by the
        channel's configurator). From then on the chain refuses its commits on this channel. It does NOT take
        back a content key the address already holds — the custodian's drive tooling handles that."""
        return self._submit("node_removed_from_channel_actant_set",
                            {"channel_id": channel_id, "actant_node": actant}, signer)

    def remove_listener(self, channel_id: int, listener: str, *, signer: Any) -> Any:
        """Take `listener` out of the channel's read set (`node_removed_from_channel_listener_set`, signed by
        the channel's configurator). The index's read gate is actants ∪ listeners, so an address in neither set
        is refused read capabilities from then on."""
        return self._submit("node_removed_from_channel_listener_set",
                            {"channel_id": channel_id, "listener": listener}, signer)

    def add_arikuri(self, kuri: str, channel_id: int, *, signer: Any, idempotent: bool = False) -> Any:
        """Actant attaches content (its kuri) to a channel. Returns the receipt (tx hash + block).

        With `idempotent=True`, re-filing a kuri the channel ALREADY holds is treated as SUCCESS
        (returns None — there is no new receipt) instead of raising `ArikuriAlreadyAdded`. The pallet
        hard-rejects duplicates, but the caller's post-condition (this kuri is on-chain) already holds,
        so a re-file is a no-op, not a failure. This is what makes crash-recovery re-drive safe on the
        anchor/commit paths: a committer that died AFTER filing an arikuri but BEFORE the custodian-
        metadata CAS landed re-files the same kuri on re-drive — without this the pallet's
        `ArikuriAlreadyAdded` would surface as a `ChainError` the anchor loop can't retry past, wedging
        the channel. Any OTHER chain error (a malformed kuri, `CallForbidden`, …) still raises."""
        try:
            return self._submit("arikuri_added", {"kuri": _kuri_arg(kuri), "channel_id": channel_id}, signer)
        except ChainError as exc:
            if idempotent and _ARIKURI_ALREADY_ADDED in str(exc):
                _log.info("arikuri %s… already on channel %s — idempotent re-file (no-op)",
                          kuri[:20], channel_id)
                return None
            raise

    def set_metadata(self, channel_id: int, kuri: str, *, signer: Any) -> None:
        """Set the channel's plain `metadata` field — NOT the custodian metadata (use `anchor_root_kuri`
        for the root_kuri, which goes through the commit-thread lock)."""
        self._submit("channel_metadata_updated",
                     {"channel_id": channel_id, "kuri": _kuri_arg(kuri)}, signer)

    def set_functional_metadata(self, channel_id: int, kuri: str, *, signer: Any) -> None:
        """Set the channel's `functional_metadata` — a config pointer DISTINCT from the custodian
        metadata (the content root). Custodian OR configurator only; ONE-WAY custodian→channel. The
        `kuri` must already be an arikuri on the channel (push the config content to the store +
        `add_arikuri` FIRST — never advertise a pointer to content that isn't there). Operators read it
        via `channel_functional_metadata` to learn the book's operating policy at startup."""
        self._submit("channel_functional_metadata_updated",
                     {"channel_id": channel_id, "kuri": _kuri_arg(kuri)}, signer)

    def set_adhoc_arikuri_policy(self, channel_id: int, allowed: bool, *, signer: Any) -> None:
        """Set the channel's `adhoc_arikuri_allowed` policy (metarium v5+, call 33). Custodian OR
        configurator only — an actant can NOT flip it (it could self-promote the channel to reject
        the other writers). `allowed=False` makes the channel COMMIT+ROOT-ONLY: `add_arikuri` and
        the batch commit are rejected (`AdHocArikuriRejected`); the only arikuris that can enter are
        the root + commit kuri that `update_custodian_metadata` writes ITSELF — which then needs no
        commit-thread lock (the from_kuri CAS is the sole write serializer), so a commit is ONE
        extrinsic. Channels default True (today's per-blob model); False is a deliberate opt-in to
        the thin trust model where "attested" means "reachable from the attested root".

        On a v6 chain call 33 survives as a COMPAT SHIM over the `ChannelCommitPolicy` struct:
        `False → Granularity::Minimal`, `True → Granularity::AdHoc`, touching only the granularity
        axis. New code sets the whole policy via `set_channel_commit_policy` (call 35)."""
        self._submit("channel_adhoc_arikuri_policy_set",
                     {"channel_id": channel_id, "allowed": bool(allowed)}, signer)

    def set_channel_commit_policy(self, channel_id: int, granularity: str, *,
                                  authorized_committer: Any = None,
                                  max_anchor_lag: Any = None, signer: Any) -> None:
        """Set the channel's WHOLE `ChannelCommitPolicy` (metarium v6, call 35) — all three axes
        atomically. Custodian OR configurator only (the call-33 gate exactly); an actant can NOT
        set it (it could self-promote to sole committer and reject the other writers).

        - `granularity`: `"Minimal"` (commit+root-only, call 23 only — the default for new books:
          cheapest, most private), `"Content"` (every changed leaf rides the batch, call 34),
          `"Detailed"` (leaves + folder list-yObjs ride the batch), or `"AdHoc"` (legacy per-blob;
          standalone `add_arikuri` admitted). `Content`/`Detailed` close the standalone entrypoint
          too — on a disciplined channel every attestation rides a commit.
        - `authorized_committer`: `Some(addr)` = ONLY that address may advance the root (calls
          23/34) or take the commit-thread lock (call 20) — the protected-branch write model;
          everyone else pushes via a kilai fork + `pull_request`. STRICT: even the custodian is
          rejected while another address holds the role (reassign here first). `None` =
          every-actant (the CAS-raced model). May be a multisig/proxy account.
        - `max_anchor_lag`: the custodian's anchor-staleness bound in BLOCKS for checkpointing
          books — recorded on-chain for watchers to alarm against, deliberately NOT
          dispatch-enforced. `None` = unbounded."""
        if granularity not in ("Minimal", "Content", "Detailed", "AdHoc"):
            raise ValueError(f"unknown granularity {granularity!r} "
                             f"(want Minimal | Content | Detailed | AdHoc)")
        self._submit("channel_commit_policy_set", {
            "channel_id": channel_id,
            "granularity": granularity,
            "authorized_committer": authorized_committer,
            "max_anchor_lag": None if max_anchor_lag is None else int(max_anchor_lag),
        }, signer)

    # ---- custodian-metadata commit thread (serializes concurrent actants) ----
    def request_commit_lock(self, channel_id: int, *, signer: Any) -> None:
        """Take the per-channel custodian-metadata commit-thread lock (an actant). Raises if another
        actant already holds it (`ChannelCustodianMetadataCommitThreadAlreadyLocked`) — the mutual
        exclusion that stops two actants updating the channel's root at the same time."""
        self._submit("channel_custodian_metadata_commit_thread_lock_requested",
                     {"channel_id": channel_id}, signer)

    def release_commit_lock(self, channel_id: int, *, signer: Any) -> None:
        """Release the commit-thread lock (the actant that holds it)."""
        self._submit("channel_custodian_metadata_commit_thread_lock_release_requested",
                     {"channel_id": channel_id}, signer)

    def force_release_commit_lock(self, channel_id: int, node: Any, *, signer: Any) -> Any:
        """RECOVERY (Root/sudo): force-release a STUCK commit-thread lock on `channel_id` held by `node`.
        Needed only when an actant DIED between taking the lock and releasing it (the normal `commit` path
        best-effort releases on any failure, so a leftover lock is rare). Composed as
        `Sudo.sudo(Metarium.force_release_channel_custodian_metadata_commit_thread_lock{channel_id, node})`,
        so `signer` must be the SUDO key — and it is gated like any signed extrinsic (in manual mode the
        operator must approve; never auto-fire a sudo recovery). `node` is the stuck holder's address (the
        actant whose commit crashed). After this, the channel's commit thread is free for the next writer."""
        return self._submit_sudo("force_release_channel_custodian_metadata_commit_thread_lock",
                                 {"channel_id": channel_id, "node": node}, signer)

    # ---- agent/node provisioning (make a fresh key USABLE on the chain) ----
    # A brand-new sr25519 address is NOT usable until three things are true (the pallet enforces
    # all three):
    #   1. FUNDED — a 0-balance address doesn't exist on-chain, so adding it to a channel's actant/listener
    #      set fails `InvalidNode`. Fund it with a real transfer (below).
    #   2. in the SCRIBE set — the pallet's "known nodes" gate: `node_added_to_channel_actant_set` /
    #      `node_added_to_channel_listener_set` require the node to be a scribe, else `InvalidNode`.
    #   3. in the CUSTODIAN set — required to CREATE a channel (`channel_added`), so an agent that must OWN a
    #      book (be its configurator) needs it.
    # These wrap the SAME sudo calls the ops evals hand-roll (ops/inventory-eval.py, ops/live-e2e-eval.py).
    def force_add_scribe(self, node: str, *, signer: Any) -> Any:
        """Sudo: add `node` to the global scribe set (`Metarium.force_add_node_to_scribe_set{node}`). A node
        MUST be a scribe before it can be added to ANY channel's actant/listener set (else `InvalidNode`).
        `signer` is the SUDO key; gated + audited like any sudo call."""
        return self._submit_sudo("force_add_node_to_scribe_set", {"node": node}, signer)

    def force_remove_scribe(self, node: str, *, signer: Any) -> Any:
        """Sudo: remove `node` from the global scribe set (`Metarium.force_remove_node_from_scribe_set{node}`,
        call_index 1) — the revoke counterpart of `force_add_scribe`. Fulfils a `revoke_address` request; the
        node loses participation (can no longer be added to any channel's actant/listener set). `signer` is the
        SUDO key (or a delegated ScribeAdmin); gated + audited like any sudo call."""
        return self._submit_sudo("force_remove_node_from_scribe_set", {"node": node}, signer)

    def force_add_custodian(self, custodian: str, *, signer: Any) -> Any:
        """Sudo: add `custodian` to the global custodian set
        (`Metarium.force_add_node_to_custodian_set{custodian}`) — needed to CREATE channels. NB the param
        name is `custodian`, not `node` (the pallet's two `force_add_*` calls differ). `signer` is the SUDO
        key."""
        return self._submit_sudo("force_add_node_to_custodian_set", {"custodian": custodian}, signer)

    def add_validator(self, who: str, *, signer: Any) -> Any:
        """Sudo: add `who` to the validator set (`Sudo.sudo(ValidatorSet.add_validator{who})`, ValidatorSet
        pallet, add_validator call). Root-gated (`AddRemoveOrigin = EnsureRoot`), so `signer` is the SUDO key.
        Param name is `who` (the validator-set pallet's arg — NOT `account`/`validator_id`). Fulfils an
        `add_validator` request filed UP by a joining node; the joiner must ALREADY have set its session keys
        (`set_session_keys`) + be funded. Activation is deferred to the next session boundary."""
        return self._submit_sudo_call("ValidatorSet", "add_validator", {"who": who}, signer)

    def set_session_keys(self, keys: str, *, signer: Any, proof: str = "0x") -> Any:
        """The joining validator registers its session keys (`Session.set_keys{keys, proof}`) — a NORMAL
        signed extrinsic by the validator's OWN account (NOT sudo). `keys` is the `author_rotateKeys()` blob
        (aura+grandpa, run ON that node); `proof` defaults to `'0x'` (unchecked for locally-rotated keys on a
        stock `impl_opaque_keys`). Precedes `add_validator`. NB: on a live node confirm the metadata shape of
        `keys` (opaque blob vs a `{aura, grandpa}` struct) before relying on this."""
        return self._submit("set_keys", {"keys": keys, "proof": proof}, signer, module="Session")

    def transfer(self, dest: str, value: int, *, signer: Any) -> Any:
        """Fund `dest` with `value` plancks via `Balances.transfer_keep_alive{dest, value}` — a REAL
        transfer from `signer`'s balance (NOT a sudo mint; keep-alive won't reap the sender). Funding is
        what makes a fresh 0-balance address exist on-chain, so it stops failing channel ACL adds with
        `InvalidNode`. A normal signed extrinsic on the `Balances` pallet (not `Metarium`, not sudo)."""
        return self._submit("transfer_keep_alive", {"dest": dest, "value": int(value)}, signer,
                            module="Balances")

    def update_custodian_metadata(self, channel_id: int, *, from_kuri: str, to_kuri: str,
                                  commit_kuri: str, signer: Any, commit_receipt: Any = None,
                                  commit_size: int = 0, release_lock: bool = True) -> None:
        """Update the channel's custodian metadata `from_kuri` → `to_kuri` with the commit attached.

        `from_kuri` must equal the channel's CURRENT custodian metadata ("" for the first anchor) —
        the compare-and-swap. Since metarium v5 the pallet writes `to_kuri` + `commit_kuri` as
        arikuris ITSELF, idempotently, after the CAS passes — pre-filing them is harmless (no-op)
        but no longer required.

        Lock discipline depends on the channel's `adhoc_arikuri_allowed` policy:
        - `True` (default, per-blob channels): the commit-thread lock is still REQUIRED — take it
          with `request_commit_lock` first; `release_lock` frees it in the same call. The lock
          serializes writers that also file standalone arikuris.
        - `False` (commit+root-only channels): NO lock — the CAS is the sole write serializer and
          this ONE extrinsic is the whole commit; `release_lock` is ignored.
        Either way a stale `from_kuri` hard-fails `ChannelCustodianMetadataMismatch` with nothing
        written. `commit_receipt` (any prior receipt) supplies the on-chain tx hash + block."""
        self._submit("channel_custodian_metadata_updated", {
            "channel_id": channel_id,
            "from_kuri": from_kuri or "",
            "to_kuri": _kuri_arg(to_kuri),
            "commit_kuri": _kuri_arg(commit_kuri),
            "commit_transaction_hash": getattr(commit_receipt, "extrinsic_hash", None) or _ZERO_HASH,
            "commit_block_number": _receipt_block_number(commit_receipt),
            "commit_size": int(commit_size),
            "release_lock": bool(release_lock),
        }, signer)

    def update_custodian_metadata_with_arikuris(self, channel_id: int, *, from_kuri: str,
                                                to_kuri: str, commit_kuri: str,
                                                arikuris: list, signer: Any,
                                                commit_receipt: Any = None, commit_size: int = 0,
                                                release_lock: bool = False) -> None:
        """The BATCH commit (metarium v5+, call 34): land `arikuris` (the commit's leaf kuris) +
        `to_kuri` + `commit_kuri` + the CAS'd root advance atomically in ONE extrinsic — the whole
        commit, lock-free. Accepted ONLY on `adhoc_arikuri_allowed=True` channels (the batch IS an
        ad-hoc write; a commit+root-only channel uses `update_custodian_metadata`). Per-kuri writes
        are idempotent — a leaf already filed standalone no-ops — while a stale `from_kuri` still
        hard-fails `ChannelCustodianMetadataMismatch` with nothing written. No lock is required (the
        CAS serializes the root advance; a concurrent locked writer loses the CAS and retries);
        `release_lock=True` releases only the signer's OWN lock. The batch is bounded by the chain's
        `MaxArikurisPerCommit` (2048 on current runtimes) — an oversized delta SPLITS into k chained
        calls of this same extrinsic, the last carrying the final root (split-don't-lock,
        `Stack._split_commit_root`), never the legacy locked path."""
        self._submit("channel_custodian_metadata_updated_with_arikuris", {
            "channel_id": channel_id,
            "from_kuri": from_kuri or "",
            "to_kuri": _kuri_arg(to_kuri),
            "commit_kuri": _kuri_arg(commit_kuri),
            "arikuris": [_kuri_arg(k) for k in arikuris],
            "commit_transaction_hash": getattr(commit_receipt, "extrinsic_hash", None) or _ZERO_HASH,
            "commit_block_number": _receipt_block_number(commit_receipt),
            "commit_size": int(commit_size),
            "release_lock": bool(release_lock),
        }, signer)

    # ---- reads (no signer) ----
    def list_arikuris(self, channel_id: int, *, include_deleted: bool = False) -> list[str]:
        """All content kuris attached to a channel (the Arikuris double-map's second keys).

        `arikuri_deleted` (call 25) is a SOFT delete: it flips the stored
        `ArikuriInfo.deleted` to `True` and re-inserts — the map entry is never removed and
        `TotalArikuris` is not decremented. Reading keys alone (the second half of a `(key, value)`
        row) is therefore not enough: it would resurrect a tombstoned kuri the moment deletes ship.
        EXCLUDES tombstones by default (the safe default for every listing caller, `verify_book`
        included — a deleted kuri should read as not-anchored, not as still-live); pass
        `include_deleted=True` for the full append-only history."""
        rows = self._client.query_map(MODULE, "Arikuris", [channel_id]) or []
        out = []
        for key, value in rows:
            val = getattr(value, "value", value)
            if not include_deleted and isinstance(val, dict) and val.get("deleted"):
                continue
            out.append(_kuri_from_key(key))
        return sorted(out)

    def has_arikuri(self, kuri: str, channel_id: int) -> bool:
        """Whether ONE kuri is anchored on the channel AND NOT a tombstone — a POINT query on the
        `Arikuris(channel_id, kuri)` double-map, O(1), vs `list_arikuris`' full-history enumeration
        (which grows unbounded over a book's life). Same guarantee for a verify-before-CAS that only
        needs to confirm its OWN commit+root kuris are on-chain. Absent entry → the
        pallet returns an empty/None value → False. A soft-deleted entry (`ArikuriInfo.deleted=True`,
        `arikuri_deleted` call 25) → also False — the same tombstone rule `list_arikuris` follows, so
        the two never disagree about one kuri."""
        res = self._client.query(MODULE, "Arikuris", [channel_id, _kuri_arg(kuri)])
        val = getattr(res, "value", res)
        if val is None:
            return False
        if isinstance(val, dict):
            return not val.get("deleted")
        return True

    def total_channels(self) -> int:
        return int(getattr(self._client.query(MODULE, "TotalChannels", []), "value", 0) or 0)

    def total_arikuris(self, channel_id: int) -> int:
        return int(getattr(self._client.query(MODULE, "TotalArikuris", [channel_id]), "value", 0) or 0)

    def _read_now(self, module: str, storage: str, params: list) -> Any:
        """One storage item at the latest block, under the pinned runtime — as a ONE-KEY multi-read.

        Not `query()`: substrate-interface's `query` fetches the head itself and then asks for THAT
        block's runtime by name, which a pin (rightly) does not short-circuit — so a pinned `query` was
        still head + header + runtime version + the read (a test gate, against the real library).
        `query_multi` reads at the latest block with a no-block runtime lookup, which the pin answers: one
        `state_queryStorageAt`. A client without it, or a multi-read that fails, reads with `query`."""
        reader = self._multi_reader()
        with self.pinned_runtime():
            if reader is not None:
                csk, multi = reader
                try:
                    rows = multi([csk(module, storage, params)])
                    obj = rows[0][1] if rows else None
                    return getattr(obj, "value", obj)
                except Exception:  # noqa: BLE001 — the ordinary read below, retried by the wrapper
                    pass
            res = self._client.query(module, storage, params)
        return getattr(res, "value", res)

    def channel_custodian_metadata(self, channel_id: int) -> Optional[str]:
        """The channel's current custodian-metadata kuri (the anchored `root_kuri`), or None if unset.
        Used as the `from_kuri` for the next anchor (the compare-and-swap)."""
        return _root_of(self._read_now(MODULE, "Channels", [channel_id]))

    def channel_functional_metadata(self, channel_id: int) -> Optional[str]:
        """The channel's `functional_metadata` kuri (the custodian-published config pointer), or None.
        Read by an operator at startup to resolve the book's operating policy — a chain read, no key."""
        res = self._client.query(MODULE, "Channels", [channel_id])
        val = getattr(res, "value", res)
        if not isinstance(val, dict):
            return None
        fm = val.get("functional_metadata")
        return _kuri_from_key(fm) if fm not in (None, "", "0x") else None

    def supports_batch_commit(self) -> bool:
        """Whether the LIVE chain's metarium pallet exposes call 34
        (`channel_custodian_metadata_updated_with_arikuris`, metarium v5+) — a CACHED feature probe
        so anchor paths can route a whole commit through one batch extrinsic on a v5 chain and fall
        back to the legacy locked path on a pre-v5 one (older chains may not have it).
        Resolution order: an explicit `supports_batch_commit` attribute on the raw client (how test
        fakes opt in/out), else the connected chain's metadata; any probe failure → False (the
        legacy path is always correct, just more extrinsics)."""
        if self._supports_batch_commit is None:
            flag = getattr(self._client, "supports_batch_commit", None)
            if flag is not None:
                self._supports_batch_commit = bool(flag)
            else:
                # LOAD THE METADATA FIRST. substrate-interface fills `.metadata` lazily, on the first
                # query — so a probe that ran BEFORE any query (exactly where `anchor_actions` calls it)
                # read `None.get_metadata_pallet`, swallowed the AttributeError, and cached FALSE for the
                # life of the client. On a chain whose pallet DOES expose call 34, every app commit and
                # every tool anchor therefore filed one `add_arikuri` extrinsic per kuri instead of one
                # batch call. A probe that
                # could not read the metadata now leaves the cache EMPTY so the next call re-asks, and
                # only a genuine pallet reading is cached.
                md = getattr(self._client, "metadata", None)
                if md is None:
                    init = getattr(self._client, "init_runtime", None)
                    if callable(init):
                        try:
                            init()
                        except Exception:  # noqa: BLE001 — a dead socket here surfaces on the read below
                            pass
                    md = getattr(self._client, "metadata", None)
                if md is None:
                    return False          # unknown right now — legacy path this time, re-probe next time
                try:
                    pallet = md.get_metadata_pallet(MODULE)
                    names = {c.name for c in (pallet.calls or [])}
                    self._supports_batch_commit = (
                        "channel_custodian_metadata_updated_with_arikuris" in names)
                except Exception:  # noqa: BLE001 — a pallet without calls / a pre-v5 shape → legacy path
                    self._supports_batch_commit = False
        return self._supports_batch_commit

    def _pin_state(self) -> "tuple[Any, Optional[_PinState]]":
        """The connection this client talks through, and its shared `_PinState` (created on first use).
        `None` for a connection that cannot carry one — the pin then passes straight through."""
        inner = getattr(self._client, "_inner", self._client)
        pin = getattr(inner, "_mnem_pin", None)
        if isinstance(pin, _PinState):
            return inner, pin
        with _PIN_GUARD:
            pin = getattr(inner, "_mnem_pin", None)
            if not isinstance(pin, _PinState):
                pin = _PinState()
                try:
                    inner._mnem_pin = pin
                except Exception:  # noqa: BLE001 — a slotted/frozen connection: no pin, calls go direct
                    return inner, None
        return inner, pin

    @contextmanager
    def pinned_runtime(self, *, max_age: float = 60.0):
        """Within this block, a runtime lookup with NO block reuses the runtime already loaded.

        **substrate-interface RE-ASKS THE CHAIN BEFORE EVERY CALL.** `init_runtime()` with no block —
        which `query_multi`, `compose_call` and `create_signed_extrinsic` all make — fetches the head,
        that block's header and the runtime version, three RPCs, to learn whether the runtime was
        upgraded since the last call. One commit made ~40 RPCs for 9 storage reads and one submit.
        Inside a pin the loaded runtime answers; it is reloaded on entry when it is older than
        `max_age`, and dropped (so the next call reloads) if anything inside raises — a submit under a
        runtime upgraded mid-pin fails, and must not keep using the stale one.

        Only a no-block lookup is short-circuited: a caller that names a block still gets that block's
        runtime. A bare/fake client without `init_runtime` passes straight through."""
        import time as _time
        inner, pin = self._pin_state()
        if pin is None or not callable(getattr(inner, "init_runtime", None)):
            yield
            return
        # THE LOCK GUARDS ENTRY AND EXIT ONLY, never the body: held across the yield it would make every
        # other thread's read on this client wait out a whole submit (~4 s of inclusion). Threads inside
        # at once share the one installed patch, which is correct for all of them.
        with pin.lock:
            if pin.depth == 0:
                if (_time.monotonic() - pin.loaded_at > max_age
                        or getattr(inner, "metadata", None) is None):
                    # THROUGH THE CONNECTION WRAPPER, never the inner object: a socket the load balancer
                    # dropped must reconnect here (`init_runtime` is a retried read). Reloading on the inner
                    # directly bypassed that, and a warm instance whose socket died could then never read
                    # the chain again.
                    self._client.init_runtime()
                    if getattr(self._client, "_inner", self._client) is not inner:
                        inner = None                     # reconnected: this pin's state was the dead socket's
                    else:
                        pin.loaded_at = _time.monotonic()
                if inner is not None:
                    self._install_pin(inner, pin)
            elif _time.monotonic() - pin.loaded_at > max_age:
                # OVERLAPPING PINS must still re-check the runtime: under continuous overlap the depth never
                # returns to 0. The class's own method, past the installed patch.
                cls_init = getattr(type(inner), "init_runtime", None)
                if callable(cls_init):
                    try:
                        cls_init(inner)
                        pin.loaded_at = _time.monotonic()
                        pin.trusted.clear()
                    except Exception:  # noqa: BLE001 — a dead socket: the body's wrapped reads reconnect
                        # NOT raised: this is the class's own method, past the reconnect wrapper, so raising
                        # here would fail every overlapping lane's read until this pin exits (a test
                        # gate). Stay pinned on the loaded runtime and do not retry for another `max_age`
                        # (retrying a dead socket on every entry, under this lock, would stall them all);
                        # the body's wrapped reads reconnect, and a submit under a stale runtime fails and
                        # drops the pin. The next depth-0 entry reloads through the wrapper.
                        pin.loaded_at = _time.monotonic()
            if inner is not None:
                pin.depth += 1
        if inner is None:
            yield                                        # this once, unpinned — correct, only not cached
            return
        try:
            yield
        except Exception:
            pin.loaded_at = 0.0                        # reload on the next pin
            raise
        finally:
            with pin.lock:
                pin.depth -= 1
                if pin.depth == 0:
                    pin.trusted.clear()
                    for name in ("init_runtime", "get_block_hash"):
                        try:
                            delattr(inner, name)        # back to the class's own method
                        except AttributeError:
                            pass

    @staticmethod
    def _install_pin(inner: Any, pin: "_PinState") -> None:
        """Patch `inner`'s runtime and genesis lookups for the life of the outermost pin. Called with the
        pin's lock held and no patch present, so `real` is always the class's own method."""
        real = inner.init_runtime

        def pinned(block_hash=None, block_id=None):
            loaded = getattr(inner, "metadata", None) is not None
            if loaded and block_id is None and (block_hash is None or block_hash in pin.trusted):
                return None
            return real(block_hash=block_hash, block_id=block_id)
        inner.init_runtime = pinned
        real_hash = getattr(inner, "get_block_hash", None)
        if callable(real_hash):
            def genesis_once(block_id=None):
                # `generate_signature_payload` asks for block 0 on EVERY signature. The genesis of a
                # connection's chain does not change.
                if block_id != 0:
                    return real_hash(block_id)
                if pin.genesis is None:
                    pin.genesis = real_hash(0)
                return pin.genesis
            inner.get_block_hash = genesis_once

    def _multi_reader(self):
        """`(create_storage_key, query_multi)` when this client can multi-read, else `None` — remembered.

        ONLY A CLIENT THAT LACKS THE METHODS is remembered as unable. A relay stands in a node-less object
        that raises on attribute access (`ChainError`); a test double may simply not have them. A read that
        FAILS on a client that has them is a dropped socket or a blip, and latching on that (as the first
        version did) put a long-lived client back on four single reads for the rest of its life."""
        if getattr(self, "_multi_unavailable", False):
            return None
        try:
            csk = self._client.create_storage_key
            multi = self._client.query_multi
        except (AttributeError, ChainError):
            csk = multi = None
        if not callable(csk) or not callable(multi):
            self._multi_unavailable = True
            return None
        return csk, multi

    def channel_anchor_state(self, channel_id: int) -> dict:
        """Everything an anchor reads from the chain, in ONE storage read:
        `{"root", "policy", "head", "size"}`.

        The root and the commit policy are both in `Channels[ch]`; the commit head and the cumulative
        size are both in `ChannelCustodianMetadataCommitThreads[ch]`. They were four separate queries —
        each with its own head lookup and runtime re-check — for two storage items. Here they are one
        `state_queryStorageAt` over both keys, so all four values also come from ONE block.

        A client without `create_storage_key`/`query_multi` (a relay, a test double) reads them
        individually, exactly as before."""
        reader = self._multi_reader()
        if reader is None:
            return self._anchor_state_one_by_one(channel_id)
        csk, multi = reader
        try:
            with self.pinned_runtime():
                keys = [csk(MODULE, "Channels", [channel_id]),
                        csk(MODULE, "ChannelCustodianMetadataCommitThreads", [channel_id])]
                rows = multi(keys)
        except Exception:  # noqa: BLE001 — THIS call reads them one by one; the next tries again
            return self._anchor_state_one_by_one(channel_id)
        found: dict = {}
        for key, obj in rows or []:
            found[getattr(key, "storage_function", None)] = getattr(obj, "value", obj)
        chan = found.get("Channels")
        thread = found.get("ChannelCustodianMetadataCommitThreads")
        return {"root": _root_of(chan), "policy": _policy_of(chan),
                "head": _head_of(thread), "size": _size_of(thread)}

    def _anchor_state_one_by_one(self, channel_id: int) -> dict:
        return {"root": self.channel_custodian_metadata(channel_id),
                "policy": self.channel_commit_policy(channel_id),
                "head": self.channel_commit_head(channel_id),
                "size": self.channel_commit_size(channel_id)}

    def channel_commit_policy(self, channel_id: int) -> dict:
        """The channel's `ChannelCommitPolicy` (metarium v6) as a dict:
        `{"granularity": "Minimal"|"Content"|"Detailed"|"AdHoc",
          "authorized_committer": Optional[address], "max_anchor_lag": Optional[int]}`.

        Version-compat derivation, so anchor paths can read ONE shape on any chain:
        - v6 ChannelInfo → the struct verbatim (the authoritative enum casing);
        - v5 ChannelInfo (bool only) → `True → AdHoc`, `False → Minimal` (the migration mapping),
          committer/lag None;
        - pre-v5 / fake without the field → `AdHoc` (the legacy default), committer/lag None.
        A chain read, no key."""
        return _policy_of(self._read_now(MODULE, "Channels", [channel_id]))

    def channel_adhoc_arikuri_allowed(self, channel_id: int) -> bool:
        """The channel's `adhoc_arikuri_allowed` policy (metarium v5) — DERIVED on a v6 chain as
        `granularity != Minimal` (the compat rule the v6 migration promises), read directly on a
        v5 one. True (the default, and the value for any pre-v5 chain whose ChannelInfo lacks
        either field) = per-blob channel: the batch commit is admitted (standalone `add_arikuri`
        only on `AdHoc`). False = commit+root-only: the anchor path uses the single lock-free
        `update_custodian_metadata`. Anchor paths branch on this ONCE per commit — a chain read,
        no key. Callers that need the write-model or lag axes read `channel_commit_policy`."""
        return self.channel_commit_policy(channel_id)["granularity"] != "Minimal"

    def channel_commit_head(self, channel_id: int) -> Optional[str]:
        """The latest commit kuri on the channel's commit thread = the next commit's
        `previous_commit_kuri`. Read from-chain so a DIFFERENT actant chains correctly off the prior
        commit (not its own stale in-memory head). None if no commit yet."""
        return _head_of(self._read_now(MODULE, "ChannelCustodianMetadataCommitThreads", [channel_id]))

    def channel_commit_size(self, channel_id: int) -> int:
        """The channel's `latest_commit_size` on the commit thread — the cumulative book size the most
        recent commit recorded (the global size counter, set by `update_custodian_metadata`). 0 if none."""
        return _size_of(self._read_now(MODULE, "ChannelCustodianMetadataCommitThreads", [channel_id]))

    def channel_state_finalized(self, channel_id: int) -> dict:
        """The channel's anchored root + commit head AT GRANDPA FINALITY —
        `{"root", "commit_kuri", "block_number", "finalized"}` — the checkpoint committer's
        anchored-head gate: the local anchored base advances only on
        finality, so an included-but-reorged anchor can never survive a whole window as a stale base.
        Reads are PINNED to the finalized block hash. Falls back to the best-head (unpinned) reads
        with `finalized: False` when the client lacks the finality surface or block-hash pinning
        (unit fakes, a pre-`.[live]` wiring) — inclusion is then the only truth available, the
        pre-checkpointing discipline, and callers may treat it as final by construction."""
        try:
            num, h = self.finalized_head()
        except ChainError:
            return {"root": self.channel_custodian_metadata(channel_id),
                    "commit_kuri": self.channel_commit_head(channel_id),
                    "block_number": None, "finalized": False}

        def _pinned(storage: str) -> Any:
            try:
                res = self._client.query(MODULE, storage, [channel_id], block_hash=h)
            except TypeError:   # a fake without pinning — its state is trivially final
                res = self._client.query(MODULE, storage, [channel_id])
            val = getattr(res, "value", res)
            return val if isinstance(val, dict) else {}

        cm = _pinned("Channels").get("custodian_metadata")
        lc = _pinned("ChannelCustodianMetadataCommitThreads").get("latest_commit_kuri")
        return {"root": _kuri_from_key(cm) if cm not in (None, "", "0x") else None,
                "commit_kuri": _kuri_from_key(lc) if lc not in (None, "", "0x") else None,
                "block_number": num, "finalized": True}

    def subscribe_channel_roots(self, channel_ids: list, on_change: Callable[[int, Optional[str]], Any],
                                *, should_stop: Optional[Callable[[], bool]] = None) -> Any:
        """BLOCKING watch on the channels' anchored roots — the event-driven replacement for interval
        polling (the request-loop watcher's core primitive).

        ONE storage subscription covers the whole watchlist: the node diffs the `Channels[id]` entries
        per block (`state_subscribeStorage`), so a quiet chain costs nothing between changes and a change
        is delivered within a block (~6s) instead of a poll interval. `on_change(channel_id,
        root_kuri|None)` fires per delivered update — INCLUDING once per key with the CURRENT value at
        subscribe time, and again for ANY field change on the entry (an ACL edit fires it too). The
        caller therefore de-dupes against its own last-seen watermark — the same idempotent compare as a
        poll — so a duplicate or non-root fire is harmless, and the initial fire doubles as catch-up.

        Returns when `should_stop()` is truthy — checked only as updates arrive (the ws blocks between
        them), so a stop is observed at the NEXT update; the watcher's fallback heartbeat bounds that
        wait. Needs the live subscription surface (`create_storage_key` + `subscribe_storage`, the
        `.[live]` extra) — raises ChainError on a client without it (e.g. the unit-test fake), so a
        caller can fall back to polling."""
        create_key = getattr(self._client, "create_storage_key", None)
        subscribe = getattr(self._client, "subscribe_storage", None)
        if not callable(create_key) or not callable(subscribe):
            raise ChainError("client has no storage-subscription surface (live `.[live]` client required)")
        keys = [create_key(MODULE, "Channels", [int(cid)]) for cid in channel_ids]

        def _handler(storage_key: Any, updated_obj: Any, *_args: Any) -> Any:
            params = getattr(storage_key, "params", None) or []
            channel_id = int(params[0])
            val = getattr(updated_obj, "value", updated_obj)
            cm = val.get("custodian_metadata") if isinstance(val, dict) else None
            on_change(channel_id, _kuri_from_key(cm) if cm not in (None, "", "0x") else None)
            if should_stop is not None and should_stop():
                return True      # a non-None return ends the subscription (substrate-interface contract)
            return None

        return subscribe(keys, _handler)

    def channels_for_listener(self, address: str) -> list[int]:
        """The channels `address` is a listener (read-ACL member) of — the `ChannelsPerListenerMap`
        reverse index. Tolerant of the decode shape (a `{channels: [...]}` info struct or a bare
        list); the exact SCALE shape is confirmed live alongside the other reads."""
        res = self._client.query(MODULE, "ChannelsPerListenerMap", [address])
        val = getattr(res, "value", res)
        if val is None:
            return []
        chans = val.get("channels", val) if isinstance(val, dict) else val
        return [int(c) for c in (chans or [])]

    def is_listener(self, channel_id: int, address: str) -> bool:
        """Is `address` in the channel's listener set (granted read)?"""
        return channel_id in self.channels_for_listener(address)

    def is_node_in_scribe_set(self, address: str) -> bool:
        """Is `address` in the global scribe set (`Metarium.ScribeSetMap`, an absent key → false)? The
        scribe set gates who can be added to a channel — check this before a redundant sudo scribe-add so
        provisioning is idempotent."""
        res = self._client.query(MODULE, "ScribeSetMap", [address])
        return bool(getattr(res, "value", res) or False)

    def is_node_in_custodian_set(self, address: str) -> bool:
        """Is `address` in the global custodian set (`Metarium.CustodianSetMap`, absent → false)? Custodian
        membership is what lets a node CREATE a channel (`channel_added`)."""
        res = self._client.query(MODULE, "CustodianSetMap", [address])
        return bool(getattr(res, "value", res) or False)

    def free_balance(self, address: str) -> int:
        """The address's free balance in plancks (`System.Account.data.free`), 0 if the account doesn't
        exist yet — so a caller can skip re-funding an already-funded agent (idempotent provisioning)."""
        res = self._client.query("System", "Account", [address])
        val = getattr(res, "value", res)
        try:
            return int(val["data"]["free"]) if isinstance(val, dict) else 0
        except (KeyError, TypeError, ValueError):
            return 0

    # ---- node info + host discovery (the read-path directory; no content fetch) ----
    def _channel_members(self, channel_id: int, field: str) -> list[str]:
        res = self._client.query(MODULE, "Channels", [channel_id])
        val = getattr(res, "value", res)
        if not isinstance(val, dict):
            return []
        return [str(a) for a in (val.get(field) or [])]

    def channel_actants(self, channel_id: int) -> list[str]:
        """The channel's actant (write-ACL) addresses."""
        return self._channel_members(channel_id, "actants")

    def channel_configurator(self, channel_id: int) -> "Optional[str]":
        """The channel's configurator — the account whose signature its seat changes need (outside a
        namespace). None for a channel that does not exist."""
        res = self._client.query(MODULE, "Channels", [channel_id])
        val = getattr(res, "value", res)
        if not isinstance(val, dict):
            return None
        c = val.get("configurator")
        return str(c) if c is not None else None

    def channel_listeners(self, channel_id: int) -> list[str]:
        """The channel's listener (read-ACL) addresses."""
        return self._channel_members(channel_id, "listeners")

    def set_node_info(self, *, ssh_pub_key: str, ip_address: str, signer: Any) -> Any:
        """Publish this node's reachable address on-chain (`node_updated`): its IP (+ SSH pubkey), so
        other actants/listeners can fetch from it. Signer must be a scribe. The IP is PUBLIC on-chain —
        the server must still gate every read (capability + sealed bytes + ACL + firewall)."""
        return self._submit("node_updated", {"ssh_pub_key": ssh_pub_key, "ip_address": ip_address}, signer)

    def node_info(self, address: str) -> Optional[dict]:
        """An address's on-chain `NodeInfo` → `{"address","ip_address","ssh_pub_key"}` (decoded), or None
        if it has published no reachable IP."""
        res = self._client.query(MODULE, "NodeInfoMap", [address])
        val = getattr(res, "value", res)
        if not isinstance(val, dict):
            return None
        raw_ip = val.get("ip_address")
        if raw_ip in (None, "", "0x"):
            return None                          # no reachable address published
        raw_ssh = val.get("ssh_pub_key")
        ssh = _kuri_from_key(raw_ssh) if raw_ssh not in (None, "", "0x") else ""
        return {"address": address, "ip_address": _kuri_from_key(raw_ip), "ssh_pub_key": ssh}

    def candidate_hosts(self, channel_id: int) -> list[dict]:
        """DISCOVERY (the read-path host directory): the candidate nodes to fetch this book from — the
        channel's actants ∪ listeners that have published a reachable IP (`NodeInfoMap`). PURE chain reads
        (no content fetch), scoped to THIS channel — O(this book's members), no global directory. The
        reader tries them in order; one that lacks the bytes is a miss → try the next (content-addressed,
        so any hit is verifiable). Returns `[{"address","ip_address","ssh_pub_key"}, ...]`."""
        seen: set[str] = set()
        hosts: list[dict] = []
        for addr in self.channel_actants(channel_id) + self.channel_listeners(channel_id):
            if addr in seen:
                continue
            seen.add(addr)
            info = self.node_info(addr)
            if info:
                hosts.append(info)
        return hosts

    # ---- book<->channel + address->books (forward-looking; light up with the pallet upgrade) ----
    def genesis_hash(self) -> str:
        """The chain's genesis hash (`get_block_hash(0)`) — the chain's permanent, verifiable identity. Used
        to derive a book's REAL UUID (`content.book_id.book_uuid` = uuid5(genesis : channel)) and to
        chain-qualify a portable `mnem://<genesis>/<bookUUID>/…` permalink. It never changes, so a caller
        reads it once and caches it."""
        h = self._client.get_block_hash(0)
        return h if isinstance(h, str) else (getattr(h, "value", None) or str(h))

    # ---- chain-write primitive: split compose / sign / submit for the keyless relay + remote signer ----
    # These power the "sign locally, post through the index/relay" path (a signer builds+signs OFFLINE, a
    # keyless relay forwards the self-signed extrinsic to author_submitExtrinsic). The relay decodes
    # NOTHING it submits — the chain validates signature/nonce/era/fee. Two shapes:
    #   OPAQUE  — signer composes+signs, posts `extrinsic_hex`; relay calls `submit_signed_extrinsic`.
    #   PREPARE — thin signer (no metadata): relay `prepare_signing_payload` → signer signs the bytes →
    #             relay `submit_prepared(call_hex, address, signature)` assembles + submits.
    def _compose(self, module: str, call_function: str, params: dict, *, sudo: bool = False) -> Any:
        """Compose a call, optionally Root-wrapped as `Sudo.sudo(...)`. Heals a stale ws first (the same
        `compose_call` internal-read hazard `_submit` guards against)."""
        self._ensure_live()
        call = self._client.compose_call(module, call_function, params)
        if sudo:
            call = self._client.compose_call("Sudo", "sudo", {"call": call})
        return call

    def _receipt_dict(self, receipt: Any) -> dict:
        """Normalize an ExtrinsicReceipt to a JSON-safe result the relay returns over HTTP. `events`
        carries the emitted events as `[{event_id, attributes}]` so a remote caller (the brain's
        SignerCloudChain) can read e.g. `ChannelCreated`'s new channel id — the one thing a relay-driven
        write can't otherwise recover (`create_channel` reads that attribute)."""
        ok = bool(getattr(receipt, "is_success", False))
        events = []
        for ev in getattr(receipt, "triggered_events", []) or []:
            v = getattr(ev, "value", ev)
            if isinstance(v, dict):
                events.append({"event_id": v.get("event_id"), "attributes": v.get("attributes")})
        return {"success": ok,
                "block_hash": getattr(receipt, "block_hash", None),
                "extrinsic_hash": getattr(receipt, "extrinsic_hash", None),
                "block_number": _receipt_block_number(receipt),
                "events": events,
                "error": None if ok else (getattr(receipt, "error_message", None) or "extrinsic failed")}

    def account_next_index(self, address: str) -> int:
        """The next usable nonce for `address` — `system_accountNextIndex`, which COUNTS ready-pool txs
        (not just the finalized `System.Account.nonce`), so back-to-back submits serialized under one lock
        advance correctly. This is the nonce a remote signer stamps into an offline-built extrinsic."""
        nonce = self._pool_nonce(address)
        return nonce if nonce is not None else int(self._client.get_account_nonce(address))

    def signing_context(self, *, include_metadata: bool = True) -> dict:
        """Everything a REMOTE signer needs to build + sign an extrinsic OFFLINE: the chain `genesis`, the
        `spec_version`/`transaction_version` (the additional-signed data), and (optionally) the runtime
        `metadata_hex` to encode calls. Metadata changes only on a runtime upgrade, so a signer caches it
        by spec_version. Pure reads — the relay serves this without any key. `get_chain_head` is itself
        retry-wrapped, so this first read self-heals a stale ws (no separate `_ensure_live` needed)."""
        head = self._client.get_chain_head()
        rv = self._client.get_block_runtime_version(head) or {}
        ctx = {"genesis": self.genesis_hash(),
               "spec_version": rv.get("specVersion"),
               "transaction_version": rv.get("transactionVersion")}
        if include_metadata:
            md = self._client.rpc_request("state_getMetadata", [None]) or {}
            ctx["metadata_hex"] = md.get("result")
        return ctx

    def build_signed_extrinsic(self, module: str, call_function: str, params: dict, keypair: Any, *,
                               sudo: bool = False, nonce: Optional[int] = None,
                               era: Optional[dict] = None, tip: int = 0) -> str:
        """Compose + sign with `keypair`, **without submitting** — returns the signed extrinsic as hex for
        a caller to POST to the relay's opaque `/chain/submit`. `nonce` explicit (from `account_next_index`
        under the signer's per-account lock) or None to let the client read it."""
        if is_extension_signer(keypair):
            raise ChainError("a signer in a browser extension cannot sign an opaque extrinsic here (its raw signing "
                             "wraps the bytes, which the chain rejects); use the prepare path")
        call = self._compose(module, call_function, params, sudo=sudo)
        kwargs: dict = {}
        if nonce is not None:
            kwargs["nonce"] = nonce
        if era is not None:
            kwargs["era"] = era
        if tip:
            kwargs["tip"] = tip
        ext = self._client.create_signed_extrinsic(call=call, keypair=keypair, **kwargs)
        return ext.data.to_hex()

    def submit_signed_extrinsic(self, extrinsic_hex: str, *, wait_for_inclusion: bool = True) -> dict:
        """OPAQUE relay path: forward an already-signed extrinsic to the node. Decodes only enough to hand
        substrate a submittable object; the chain validates signature/nonce/era/fee. NEVER auto-retried —
        a disconnect after send may mean it landed. Returns the normalized receipt dict."""
        from scalecodec.base import ScaleBytes  # noqa: PLC0415 — live/scale only
        self._ensure_live()
        ext = self._client.create_scale_object("Extrinsic", data=ScaleBytes(extrinsic_hex))
        ext.decode()
        receipt = self._client.submit_extrinsic(ext, wait_for_inclusion=wait_for_inclusion)
        return self._receipt_dict(receipt)

    def prepare_signing_payload(self, module: str, call_function: str, params: dict, address: str, *,
                                sudo: bool = False, nonce: Optional[int] = None,
                                era: Optional[dict] = None, tip: int = 0) -> dict:
        """PREPARE relay path (for a thin signer/wallet that carries no metadata): compose the call, reserve
        the nonce, and return the raw `payload_hex` for the signer to sr25519-sign. The signer sends the
        SAME call SPEC (module/call/params/sudo) back to `submit_prepared`, which RE-COMPOSES it — we do
        NOT return/round-trip the call as hex, because a call decoded from hex re-encodes with a
        `call_index` that scalecodec REFUSES under V14 portable_registry metadata (a live-caught
        `NotImplementedError` in `GenericCall.process_encode`). `compose_call` is deterministic, so the
        re-composed bytes match these, and the external signature stays valid. The relay owns the nonce
        here (its per-account lock)."""
        call = self._compose(module, call_function, params, sudo=sudo)
        if nonce is None:
            nonce = self.account_next_index(address)
        payload = self._client.generate_signature_payload(call=call, era=era, nonce=nonce, tip=tip)
        out = {"payload_hex": payload.to_hex(), "nonce": nonce, "era": era, "tip": tip}
        try:
            out["extension"] = self.extension_payload(call, address, nonce=nonce, era=era, tip=tip)
        except ExtensionPayloadUnavailable as e:
            out["extension_unavailable"] = str(e)
        return out

    def extension_payload(self, call: Any, address: str, *, nonce: int, era: Optional[dict] = None,
                          tip: int = 0) -> dict:
        """The SAME signing payload as `generate_signature_payload`, in the shape a Polkadot-style browser
        extension's `signer.signPayload` takes (polkadot-js `SignerPayloadJSON`): the extension rebuilds the
        payload bytes from these fields and signs them, which its `signRaw` cannot do for an extrinsic (it wraps
        raw bytes in `<Bytes>…</Bytes>`, and the chain then rejects the signature). Immortal era only (the
        relay's and the room's writes use it); a mortal era raises `ExtensionPayloadUnavailable`.

        The caller should check the extension's signature against `payload_hex` before submitting: an
        extension that encoded a field differently signs different bytes, and the chain would only say "bad
        signature"."""
        if era not in (None, "00", {}):
            raise ExtensionPayloadUnavailable("a mortal era is not offered to an extension signer")
        try:
            names = list(self._client.metadata.get_signed_extensions().keys())
        except Exception as e:  # noqa: BLE001 — no metadata to read the signed extensions from
            raise ExtensionPayloadUnavailable(f"the runtime's signed extensions are unknown ({type(e).__name__})")
        known = {"CheckNonZeroSender", "CheckSpecVersion", "CheckTxVersion", "CheckGenesis", "CheckMortality",
                 "CheckEra", "CheckNonce", "CheckWeight", "ChargeTransactionPayment", "CheckMetadataHash"}
        # A newer runtime adds extensions a wallet may not name (polkadot-sdk's AuthorizeCall and WeightReclaim).
        # One that is ZERO-SIZE in both parts (its extra data and its additional signed data, read from the
        # runtime's own type registry) puts no bytes in the payload, so a wallet that treats it as a no-op signs
        # the same bytes; one that carries data is still refused, and the caller checks the signature against
        # `payload_hex` anyway.
        unknown = [n for n in names if n not in known and not _zero_size_extension(self._client.metadata, n)]
        if unknown:
            raise ExtensionPayloadUnavailable(f"the runtime has signed extensions an extension may not know: "
                                              f"{unknown}")
        # the SAME runtime versions generate_signature_payload encodes (the loaded runtime), not a fresh head read:
        # a runtime upgrade between the two would have the extension sign a version the payload does not carry
        spec = getattr(self._client, "runtime_version", None)
        txv = getattr(self._client, "transaction_version", None)
        if not isinstance(spec, int) or not isinstance(txv, int):
            rv = self._client.get_block_runtime_version(self._client.get_chain_head()) or {}
            spec, txv = rv.get("specVersion"), rv.get("transactionVersion")
        genesis = self.genesis_hash()
        data = getattr(call, "data", None)
        method = data.to_hex() if hasattr(data, "to_hex") else str(data)
        out = {"address": address, "blockHash": genesis, "blockNumber": "0x00000000", "era": "0x00",
               "genesisHash": genesis, "method": method, "nonce": f"0x{int(nonce):08x}",
               "signedExtensions": names, "specVersion": f"0x{int(spec):08x}",
               "tip": f"0x{int(tip):032x}", "transactionVersion": f"0x{int(txv):08x}",
               "version": 4}
        if "CheckMetadataHash" in names:
            out["mode"] = 0                                  # no metadata hash: what generate_signature_payload uses
        return out

    def submit_prepared(self, module: str, call_function: str, params: dict, address: str, signature: str,
                        *, sudo: bool = False, nonce: int, era: Optional[dict] = None, tip: int = 0,
                        wait_for_inclusion: bool = True, split_errors: bool = False) -> dict:
        """PREPARE relay path: RE-COMPOSE the call from the SAME spec the signer signed in
        `prepare_signing_payload` (deterministic → byte-identical → the external signature verifies),
        assemble the extrinsic with that EXTERNAL `signature`, and submit. Re-composing (vs decoding a
        `call_hex`) is what avoids the V14 re-encode `NotImplementedError` — a freshly composed call
        carries no `call_index`. `address` is public-only; a signature that doesn't verify is rejected by
        the node. Returns the normalized receipt dict.

        `split_errors=True` (a caller that must know whether an extrinsic can have landed, such as a sudo act's
        signer) tells the three stages apart: an error while assembling is `ExtrinsicNotSent`; an error from the
        node's submit call is raised as it is (the caller reads its JSON-RPC code); an error while reading the
        receipt after the node took it is `ExtrinsicSentUnread`. Without it, the behaviour is unchanged."""
        from substrateinterface import Keypair  # noqa: PLC0415 — live only
        if not split_errors:
            call = self._compose(module, call_function, params, sudo=sudo)   # same bytes as prepare (deterministic)
            pub = Keypair(ss58_address=address)
            ext = self._client.create_signed_extrinsic(call=call, keypair=pub, nonce=nonce, era=era, tip=tip,
                                                       signature=signature)
            receipt = self._client.submit_extrinsic(ext, wait_for_inclusion=wait_for_inclusion)
            return self._receipt_dict(receipt)
        try:
            call = self._compose(module, call_function, params, sudo=sudo)
            pub = Keypair(ss58_address=address)
            ext = self._client.create_signed_extrinsic(call=call, keypair=pub, nonce=nonce, era=era, tip=tip,
                                                       signature=signature)
        except Exception as e:  # noqa: BLE001 — nothing left this process
            raise ExtrinsicNotSent(f"{type(e).__name__}: {e}") from e
        receipt = self._client.submit_extrinsic(ext, wait_for_inclusion=wait_for_inclusion)
        try:
            return self._receipt_dict(receipt)
        except Exception as e:  # noqa: BLE001 — the node took it: it may be in a block
            raise ExtrinsicSentUnread(f"{type(e).__name__}: {e}",
                                      getattr(receipt, "extrinsic_hash", None)) from e

    def channel_for_book(self, book_uuid: str) -> Optional[int]:
        """Resolve a bookUUID → its channel id via the on-chain `BookUuidToChannel` map (so a portable
        `mnem://<book>/…` identity resolves on-chain). None until the book is bound / pre-upgrade."""
        res = self._client.query(MODULE, "BookUuidToChannel", [book_uuid])
        val = getattr(res, "value", res)
        return int(val) if val not in (None, 0, "", "0x") else None

    def principal_channel_of(self, address: str) -> Optional[int]:
        """Resolve an address → the channel holding that operator's infrastructure-inventory book, via the
        on-chain `PrincipalChannelOf` map (a keyed O(1) read — no enumeration, no purpose tag, no
        channel-1 convention). None if inventory isn't bootstrapped for the address. This is the resolver
        `find_principal` (content/principal.py) builds on."""
        res = self._client.query(MODULE, "PrincipalChannelOf", [address])
        val = getattr(res, "value", res)
        return int(val) if val not in (None, 0, "", "0x") else None

    def submit_call(self, module: str, call_function: str, params: dict, *, signer: Any,
                    sudo: bool = False) -> Any:
        """Generic public write: compose + sign + submit ANY pallet call through the SAME approval gate +
        audit trail as the named helpers (`set_principal_channel`, `add_actant`, …). The chain-submit
        transport (`mnembook.transport`) drives its direct-RPC path through this so any call can be routed
        RPC-or-relayer without a bespoke method per call. `sudo=True` Root-wraps the call via `Sudo.sudo`."""
        if sudo:
            return self._submit_sudo_call(module, call_function, params, signer)
        return self._submit(call_function, params, signer, module=module)

    def set_principal_channel(self, *, channel_id: int, signer: Any) -> Any:
        """Point the signer's OWN inventory at `channel_id` (`set_principal_channel`, self-keyed → no
        hijack; re-setting = an inventory migration). The channel must already exist (else
        `ChannelNotFound`)."""
        return self._submit("set_principal_channel", {"channel_id": channel_id}, signer)

    def set_book_uuid(self, channel_id: int, book_uuid: str, *, signer: Any) -> Any:
        """Bind a channel to its bookUUID on-chain (`channel_book_uuid_set`) — so a portable
        `mnem://<chain>/<bookUUID>/…` identity resolves `bookUUID → channel`. The signer must be a scribe +
        the channel's configurator or custodian; **bind-once in both directions** (re-binding raises
        `ChannelBookUuidAlreadySet` / `BookUuidAlreadyBound`). `book_uuid` is the book's REAL UUID
        (`content.book_id.book_uuid`), passed verbatim (substrate UTF-8-encodes it to `BoundedVec<u8>`),
        NEVER the human label."""
        return self._submit("channel_book_uuid_set", {"channel_id": channel_id, "book_uuid": book_uuid}, signer)

    def book_uuid_of(self, channel_id: int) -> Optional[str]:
        """The channel's bookUUID (the reverse of `channel_for_book`) — to DISPLAY a book list resolved
        from `books_for_address`. Reads the additive `ChannelBookUuid` map (a `BoundedVec<u8>` UTF-8 string,
        NOT a `ChannelInfo` field — the binding is a separate map, so no storage migration). None if the
        channel carries no bookUUID (unbound / pre-upgrade)."""
        res = self._client.query(MODULE, "ChannelBookUuid", [channel_id])
        return _decode_utf8_value(getattr(res, "value", res))

    def books_for_address(self, address: str) -> list[tuple[int, str]]:
        """Every (channel_id, role) an address is a member of — actant/listener/… — via the iterable
        `ChannelMembership` double map, by off-chain prefix iteration (paginated; scales to many books).
        A *user* (a principal with several keys) unions this over their addresses. Empty pre-upgrade."""
        out: list[tuple[int, str]] = []
        for key, value in (self._client.query_map(MODULE, "ChannelMembership", [address]) or []):
            ch = getattr(key, "value", key)
            if isinstance(ch, (list, tuple)):
                ch = ch[-1]
            out.append((int(ch), str(getattr(value, "value", value))))
        return out

    # ---- finality reads + membership snapshots (the index's channel-ACL projection) ----
    def _block_hash_str(self, h: Any) -> str:
        return h if isinstance(h, str) else (getattr(h, "value", None) or str(h))

    def finalized_head(self) -> tuple[int, str]:
        """`(block_number, block_hash)` of the latest FINALIZED block — the ACL projector's ground truth
        (a projection applied at finality can be behind, never wrong: a reorg cannot resurrect a revoked
        grant). Live-only surface (`.[live]` extra) — raises ChainError on a client without it."""
        get_fin = getattr(self._client, "get_chain_finalised_head", None)
        get_num = getattr(self._client, "get_block_number", None)
        if not callable(get_fin) or not callable(get_num):
            raise ChainError("client has no finality surface (live `.[live]` client required)")
        h = self._block_hash_str(get_fin())
        return int(get_num(h)), h

    def chain_head_number(self) -> int:
        """The best (unfinalized) head's block number — the other half of the finality-stall gauge
        (`chain_head − finalized_head`): during a GRANDPA stall a revoke can be included-but-unfinalized
        and invisible to a finalized projection, so a stall past a bound must fail authorization closed."""
        get_head = getattr(self._client, "get_chain_head", None)
        get_num = getattr(self._client, "get_block_number", None)
        if not callable(get_head) or not callable(get_num):
            raise ChainError("client has no head surface (live `.[live]` client required)")
        return int(get_num(self._block_hash_str(get_head())))

    def channels_snapshot(self, *, block_hash: Optional[str] = None) -> dict[int, dict]:
        """EVERY channel's membership — `{channel_id: {"actants": [...], "listeners": [...]}}` — read as
        STATE (one `query_map` over `Channels`), optionally pinned to a block hash (pass the finalized
        hash so the snapshot is reorg-proof). This is the ACL projector's fetch: it watches the membership
        STORAGE, not call/event shapes, so a grant made via batch/proxy/sudo/a-new-call-path lands the
        same as a direct call. STRICT decode — an entry that doesn't carry list-shaped actant/listener
        fields raises ChainError, the projector's fail-stop contract (halt + alarm, never
        skip-and-advance)."""
        rows = (self._client.query_map(MODULE, "Channels", [], block_hash=block_hash)
                if block_hash is not None else self._client.query_map(MODULE, "Channels", []))
        out: dict[int, dict] = {}
        for key, value in rows or []:
            cid = getattr(key, "value", key)
            if isinstance(cid, (list, tuple)):
                cid = cid[-1]
            cid = int(cid)
            val = getattr(value, "value", value)
            if not isinstance(val, dict):
                raise ChainError(f"undecodable Channels[{cid}] entry ({type(val).__name__}) — "
                                 f"halting the ACL projection rather than skipping it")
            actants, listeners = val.get("actants"), val.get("listeners")
            if not isinstance(actants, (list, tuple)) or not isinstance(listeners, (list, tuple)):
                raise ChainError(f"Channels[{cid}] carries no list-shaped actants/listeners — "
                                 f"halting the ACL projection rather than skipping it")
            cust = val.get("custodian")   # the scope key for per-custodian projections (passthrough)
            out[cid] = {"actants": [str(a) for a in actants],
                        "listeners": [str(x) for x in listeners],
                        "custodian": str(cust) if cust else None}
        return out

    def channel_roots_snapshot(self, *, block_hash: Optional[str] = None) -> dict[int, dict]:
        """EVERY channel's anchored root + owning custodian — `{channel_id: {"root": kuri|None,
        "custodian": ss58|None}}` — as ONE `query_map` over `Channels`: the chain-wide refresh
        sweep's fetch (O(1) RPCs regardless of channel count, vs a per-channel read), with the
        custodian included so the sweep can SCOPE to one custodian's channels without extra reads.
        TOLERANT decode, unlike `channels_snapshot`'s fail-stop contract: the path→kuri refresh is
        best-effort + self-healing, so an undecodable entry maps
        to None fields (skipped by the sweep, healed by a later pass) rather than halting a cursor
        it doesn't have."""
        rows = (self._client.query_map(MODULE, "Channels", [], block_hash=block_hash)
                if block_hash is not None else self._client.query_map(MODULE, "Channels", []))
        out: dict[int, dict] = {}
        for key, value in rows or []:
            cid = getattr(key, "value", key)
            if isinstance(cid, (list, tuple)):
                cid = cid[-1]
            try:
                cid = int(cid)
            except (TypeError, ValueError):
                continue
            val = getattr(value, "value", value)
            if not isinstance(val, dict):
                out[cid] = {"root": None, "custodian": None}
                continue
            cm = val.get("custodian_metadata")
            cust = val.get("custodian")
            out[cid] = {"root": _kuri_from_key(cm) if cm not in (None, "", "0x") else None,
                        "custodian": str(cust) if cust else None}
        return out

    def channel_configurator_of(self, channel_id: int) -> Optional[str]:
        """The channel's `configurator` — the ONE address the pallet lets sign its ACL adds
        (`node_added_to_channel_{actant,listener}_set` are `[channel.configurator signs]`). Distinct from
        `custodian`: a project book is configured by the key that created it, which need not be the
        custodian's, and a grant signed by anyone else is refused with CallForbidden. One storage read."""
        res = self._client.query(MODULE, "Channels", [channel_id])
        val = getattr(res, "value", res)
        if not isinstance(val, dict):
            return None
        conf = val.get("configurator")
        return str(conf) if conf else None

    def channel_custodian_of(self, channel_id: int) -> Optional[str]:
        """The channel's owning `custodian` address (the scope key for per-custodian hooks), or None.
        One storage read — the lazy per-channel form of `channel_roots_snapshot`'s custodian field."""
        res = self._client.query(MODULE, "Channels", [channel_id])
        val = getattr(res, "value", res)
        if not isinstance(val, dict):
            return None
        cust = val.get("custodian")
        return str(cust) if cust else None

    def books_snapshot(self, *, block_hash: Optional[str] = None) -> dict[str, int]:
        """Every `book_uuid → channel_id` binding (the `BookUuidToChannel` map) as one `query_map` —
        projected alongside the membership snapshot so `authorize` resolves book→channel from LOCAL state
        too (the last per-request chain read on the broker's hot path). Same strict-decode fail-stop
        contract as `channels_snapshot`."""
        rows = (self._client.query_map(MODULE, "BookUuidToChannel", [], block_hash=block_hash)
                if block_hash is not None else self._client.query_map(MODULE, "BookUuidToChannel", []))
        out: dict[str, int] = {}
        for key, value in rows or []:
            book = _decode_utf8_value(getattr(key, "value", key))
            ch = getattr(value, "value", value)
            try:
                if not book:
                    raise ValueError("empty book uuid")
                out[book] = int(ch)
            except (TypeError, ValueError) as e:
                # normalize EVERY decode-shape surprise into the fail-stop contract's error type
                raise ChainError(f"undecodable BookUuidToChannel entry ({book!r} → {ch!r}: {e}) — "
                                 f"halting the ACL projection rather than skipping it") from e
        return out

    def principal_channels_snapshot(self, *, block_hash: Optional[str] = None) -> dict[str, int]:
        """Every `address → principal channel` binding (the `PrincipalChannelOf` map) as ONE `query_map` —
        the keyed per-address `principal_channel_of` read done chain-wide in a single pass, so a
        custodian-config propagate can ENUMERATE every seated operator (the exhaustiveness cross-check
        against the durable member registry) without an O(operators) walk of point reads.
        TOLERANT decode, like `channel_roots_snapshot` (not `books_snapshot`'s fail-stop): this backs a
        best-effort sweep, not an ACL projection, so an undecodable row is SKIPPED (healed by a later pass)
        rather than halting the enumeration."""
        rows = (self._client.query_map(MODULE, "PrincipalChannelOf", [], block_hash=block_hash)
                if block_hash is not None else self._client.query_map(MODULE, "PrincipalChannelOf", []))
        out: dict[str, int] = {}
        for key, value in rows or []:
            addr = str(getattr(key, "value", key))
            val = getattr(value, "value", value)
            try:
                out[addr] = int(val)
            except (TypeError, ValueError):
                continue
        return out

    def block_hash_of(self, block_number: int) -> str:
        """The block hash at this height — the block-digest listener's walk primitive."""
        return self._block_hash_str(self._client.get_block_hash(int(block_number)))

    def block_events(self, block_hash: str) -> list:
        """EVERY event in the block, normalized to `bootstrap.block_events.BlockEvent`-shaped dicts:
        `{"module_id", "event_id", "attributes"}` — the block-digest listener's read (a block's events
        are the complete record of what changed in it, so digesting them is O(changes), never
        O(channels)). Events, not extrinsic shapes: a batch/proxy/sudo-wrapped call emits the same
        pallet events as a direct one. Raises ChainError when the client lacks the live event surface
        or the block's events can't be read at all (pruned state, dead ws) — the CALLER owns the
        conservative fallback; an individually odd record is skipped (handlers decode tolerantly)."""
        get_events = getattr(self._client, "get_events", None)
        if not callable(get_events):
            raise ChainError("client has no event surface (live `.[live]` client required)")
        out = []
        for ev in get_events(block_hash=block_hash) or []:
            v = getattr(ev, "value", ev)
            if not isinstance(v, dict):
                continue
            inner = v.get("event") if isinstance(v.get("event"), dict) else v
            module_id, event_id = inner.get("module_id"), inner.get("event_id")
            if not module_id or not event_id:
                continue
            out.append({"module_id": str(module_id), "event_id": str(event_id),
                        "attributes": inner.get("attributes")})
        return out

    def subscribe_finalized_heads(self, on_head: Callable[[Optional[int]], Any], *,
                                  should_stop: Optional[Callable[[], bool]] = None) -> Any:
        """BLOCKING subscription to FINALIZED block headers — the ACL projector's wake signal (the
        state-machine trigger; polling is only its reconnect fallback). `on_head(block_number|None)`
        fires per finalized header. Returns when `should_stop()` is truthy (checked as headers arrive).
        Raises ChainError on a client without the live surface."""
        sub = getattr(self._client, "subscribe_block_headers", None)
        if not callable(sub):
            raise ChainError("client has no header-subscription surface (live `.[live]` client required)")

        def _handler(obj: Any, *_args: Any) -> Any:
            val = getattr(obj, "value", obj)
            header = val.get("header", val) if isinstance(val, dict) else {}
            num = header.get("number") if isinstance(header, dict) else None
            if isinstance(num, str):
                num = int(num, 16) if num.startswith("0x") else int(num)
            on_head(int(num) if num is not None else None)
            if should_stop is not None and should_stop():
                return True   # a non-None return ends the subscription (substrate-interface contract)
            return None

        return sub(_handler, finalized_only=True)


def _ensure_tls_ca(ws_url: str) -> None:
    """For a ``wss://`` RPC (a public/hosted gateway), point the TLS layer at certifi's CA bundle if the
    process has none set. A gateway that omits an intermediate cert makes the websocket client fail to chain
    to a CA — ``curl`` works (system trust) but the Python client raises *"unable to get local issuer
    certificate"* (otherwise the user must set ``SSL_CERT_FILE`` by hand). Best-effort + idempotent
    (only fills unset vars), so a correctly-trusted endpoint is unaffected."""
    if not ws_url.startswith("wss://"):
        return
    import os  # noqa: PLC0415
    try:
        import certifi  # noqa: PLC0415
    except Exception:  # noqa: BLE001 — certifi absent: leave system trust as-is
        return
    bundle = certifi.where()
    os.environ.setdefault("SSL_CERT_FILE", bundle)
    os.environ.setdefault("REQUESTS_CA_BUNDLE", bundle)


# the idempotent READ surface — safe to reconnect + retry. Writes (submit_extrinsic) are NEVER auto-retried
# (a connection error after submission may mean the extrinsic LANDED — a retry would double-act).
# `query_multi` and `init_runtime` are reads too: the anchor state is one multi-read, and a pin reloads
# the runtime through this wrapper so a dropped socket reconnects there.
_RETRY_READS = frozenset({"query", "query_map", "query_multi", "init_runtime", "get_block_hash",
                          "rpc_request", "get_chain_head", "get_chain_finalised_head", "get_block_number",
                          # the namespace-support check: it runs init_runtime inside, so a stale ws must
                          # reconnect here too, or every namespace read raises until something else heals it
                          "get_metadata_storage_function"})


class _ReconnectingSubstrate:
    """Wrap a SubstrateInterface so a STALE websocket doesn't wedge reads. substrate-interface holds a
    long-lived ws and does NOT auto-reconnect, so after the node restarts (a cutover, a redeploy, launchd
    churn) the next chain read raises — which surfaced as the index's `/authorize` returning **500** (the
    listener-check query threw) until someone manually bounced it. Here: a read that raises rebuilds the
    connection and retries ONCE. Only idempotent reads are retried; everything else (incl. `submit_extrinsic`)
    passes straight through — never auto-retry a write."""

    def __init__(self, factory):
        self._factory = factory
        self._inner = factory()

    def _reconnect(self) -> None:
        try:
            fresh = self._factory()
        except Exception:  # noqa: BLE001 — keep the old handle; the retry below surfaces the real error
            return
        old, self._inner = self._inner, fresh
        if old is fresh:            # a factory that hands back the SAME handle (a test double) — closing
            return                  # it would kill the live one
        # CLOSE the orphan. `SubstrateInterface.__init__` sets `self.extensions =
        # ExtensionInterface(self)` — a reference CYCLE — so a dropped handle is not
        # refcount-collectable and its websocket fd survives until a gen-2 cyclic GC pass; a
        # long-lived holder that reconnects repeatedly would accumulate live ws fds. Best-effort:
        # the swap has already happened, so a close failure must not surface.
        try:
            old.close()
        except Exception:  # noqa: BLE001 — a fake / half-dead handle may have no usable close
            pass

    def __getattr__(self, name):
        attr = getattr(self._inner, name)            # self._inner is a real attr → no __getattr__ recursion
        if name not in _RETRY_READS or not callable(attr):
            return attr
        def _read(*args, **kwargs):
            try:
                return getattr(self._inner, name)(*args, **kwargs)
            except Exception:  # noqa: BLE001 — likely a stale ws: reconnect + retry the (idempotent) read ONCE
                self._reconnect()
                return getattr(self._inner, name)(*args, **kwargs)
        return _read


def _dial_first(ws_urls: list, make: Callable[[str], Any]) -> Any:
    """Connect to the FIRST endpoint in `ws_urls` that answers (`make(url)`), raising the last error if
    none does. The order IS the policy — a resident authority lists its local node first and a remote
    gateway as fallback, and because `_ReconnectingSubstrate` re-runs this factory on every reconnect,
    recovery walks the list from the top: a restarted local node is preferred again as soon as it's back."""
    last: Optional[Exception] = None
    for url in ws_urls:
        try:
            return make(url)
        except Exception as e:  # noqa: BLE001 — an unreachable endpoint: fall through to the next
            last = e
    raise last if last else ChainError("no RPC endpoints given")


WS_READ_TIMEOUT_DEFAULT = 120.0   # seconds a single websocket recv may block before it is a dead socket


def ws_read_timeout() -> float:
    """How long ONE websocket read may block (env `MNEM_WS_READ_TIMEOUT`, default 120 s). A public RPC behind
    a load balancer drops idle connections SILENTLY: the TCP side stays half-open, so `recv()` never errors
    and never returns — the reconnect armor (`_ReconnectingSubstrate`, `make_rpc_resilient`) only fires on
    an exception it never gets. Without it a reader can sit in `SSL_read`
    indefinitely, with every record read and every stage queued behind it until the process restarts. With a
    read timeout the dead socket RAISES (`WebSocketTimeoutException`), the wrapper reconnects, the read is
    retried. 120 s is well above any legitimate wait (inclusion ~6 s, finalization ~20 s) so a slow-but-live
    anchor is never mistaken for a dead socket."""
    raw = os.environ.get("MNEM_WS_READ_TIMEOUT")
    try:
        v = float(raw) if raw else WS_READ_TIMEOUT_DEFAULT
    except ValueError:
        v = WS_READ_TIMEOUT_DEFAULT
    return v if v > 0 else WS_READ_TIMEOUT_DEFAULT


def ws_options(read_timeout: Optional[float] = None) -> dict:
    """The `ws_options` every long-lived `SubstrateInterface` must be dialed with (see `ws_read_timeout`).
    `read_timeout` (seconds, > 0) overrides the process default for ONE connection — a subscription that
    expects a message every block (the watcher's finalized-head listener) can call a socket dead far sooner
    than a request/response client may. A missing, zero, negative, unparseable or infinite value keeps the
    default, so an override can never switch the timeout off."""
    if read_timeout is not None:
        try:
            v = float(read_timeout)
        except (TypeError, ValueError):
            v = 0.0
        if v > 0 and v != float("inf"):
            return {"timeout": v}
    return {"timeout": ws_read_timeout()}


def dial_substrate(ws_url, *, read_timeout: Optional[float] = None) -> Any:
    """A SubstrateInterface dialed through the STALE-SOCKET armor — `_ReconnectingSubstrate` over
    `_dial_first` — for callers that need the raw substrate-like client rather than a full
    `MnembookClient` (e.g. `build_stack(chain_client=…)`, which wraps it itself).

    PUBLIC because the alternative was proven wrong: a long-lived service that dials a bare
    `SubstrateInterface(url=rpc)` can be wedged PERMANENTLY by one idle-dropped
    websocket — every read raises BrokenPipeError, nothing reconnects, and every retry keeps the instance warm
    enough to never recycle (the same wedge class the
    wrapper was built for when it 500'd the index's /authorize). substrate-interface holds a long-lived
    ws and does not auto-reconnect, so ANY long-lived holder must dial through this.

    `ws_url` is a single URL or an ORDERED fallback list, exactly as `connect()` takes it; `read_timeout`
    tightens this connection's socket read timeout (`ws_options`)."""
    from substrateinterface import SubstrateInterface  # noqa: PLC0415 (intentionally lazy)

    urls = [ws_url] if isinstance(ws_url, str) else [u for u in ws_url if u]
    for u in urls:
        _ensure_tls_ca(u)
    return _ReconnectingSubstrate(lambda: _dial_first(
        urls, lambda u: SubstrateInterface(url=u, ws_options=ws_options(read_timeout))))


def connect(ws_url="ws://127.0.0.1:9944", *, approver: "Optional[Approver]" = None,
            auto_sign: bool = False, read_timeout: Optional[float] = None) -> MnembookClient:
    """Live client against a node's RPC (live-only — ``.[live]`` extra). Defaults to **manual signing**
    (`auto_sign=False`): real operation requires an approver per extrinsic, so pass one — or opt into auto
    mode with `auto_sign=True`. A ``wss://`` URL (a hosted gateway) gets a certifi CA bundle automatically
    (`_ensure_tls_ca`), and the connection is wrapped so a stale websocket reconnects on the next READ
    (`_ReconnectingSubstrate`) — so a node restart doesn't 500 the index's `/authorize`.

    `ws_url` may be a single URL or an ORDERED list of fallbacks (`_dial_first`): put the local node's
    loopback first and the remote gateway last, so the connection — and every reconnect — relies on the
    remote RPC only while the local node is down. `read_timeout` tightens the socket read timeout for this
    connection only (`ws_options`) — e.g. a block-cadence subscription that should notice a dead socket
    within the index's heartbeat window rather than after the process-wide default."""
    return MnembookClient(dial_substrate(ws_url, read_timeout=read_timeout), approver=approver,
                          auto_sign=auto_sign)
