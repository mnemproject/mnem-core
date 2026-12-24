"""Reliable, idempotent, tx-hash-capturing chain writes for a CLOUD writer (no local node).

This is a thin, reusable layer over `MnembookClient` (the authoritative chain-write surface) for
code that originates chain writes FROM THE CLOUD — the custodian cloud session's admit/seat, the
deployer, any future cloud-originated extrinsic. Two properties it adds on top of the bare client:

1. **Every op returns a `TxResult` carrying the transaction hash + block.** You post that hash
   alongside the kilai book update into the correspondence/request book, so the on-chain act and the
   book record are verifiably linked (`TxResult.as_audit()` is the ready-to-file dict).

2. **Reliability by IDEMPOTENCE, not blind retry.** A write is never auto-retried — a disconnect
   after submission may mean the extrinsic LANDED, and a retry would double-act (the client's own
   rule). Instead each op reads the target state first (or catches the pallet's "already" error) and
   SKIPS when the post-condition already holds, so a re-drive after a crash/timeout is safe. Reads
   and reconnects ride `MnembookClient`'s reconnecting client (loopback-first, gateway-fallback).

The RPC endpoint is passed to `connect()` as an ordered list — put the tenant node's reachable
endpoint first. `auto_sign=True` is correct for a cloud session executing an operator-APPROVED action
(the console click is the human gate); pass an `approver` for a per-extrinsic manual gate instead.

Book WRITES (filing a principal / whoami yObj) are NOT done here — those go through **kilai**
(the remote-actant push: bytes to the durable store + the root anchor). This module owns only the
standalone chain extrinsics kilai does not: the scribe whitelist, funding, and channel ACL grants.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from .client import ChainError, MnembookClient, _receipt_block_number, _ZERO_HASH
from .client import connect as _connect

# Pallet error fragments that mean "the post-condition already holds" — treated as an idempotent SKIP,
# not a failure. Conservative substring match (the pallet's error text varies by version).
_ALREADY_MARKERS = ("already", "AlreadyExists", "DuplicateNode", "NodeAlreadyExists",
                    "AlreadyMember", "AlreadyInSet")


def _is_already(exc: Exception) -> bool:
    s = str(exc)
    return any(m.lower() in s.lower() for m in _ALREADY_MARKERS)


@dataclass(frozen=True)
class TxResult:
    """The outcome of one chain op. `tx_hash`/`block` are the on-chain proof to post with the book
    update; `skipped` is True when the op was an idempotent no-op (post-condition already held)."""
    call: str
    tx_hash: str = ""
    block: Optional[int] = None
    skipped: bool = False

    def as_audit(self) -> dict:
        """The dict to fold into the correspondence/request-book record (the on-chain↔book link)."""
        return {"call": self.call, "tx_hash": self.tx_hash, "block": self.block, "skipped": self.skipped}


def _tx(call: str, receipt: Any, *, skipped: bool = False) -> TxResult:
    if skipped or receipt is None:
        return TxResult(call=call, skipped=True)
    return TxResult(call=call,
                    tx_hash=getattr(receipt, "extrinsic_hash", None) or _ZERO_HASH,
                    block=_receipt_block_number(receipt))


class CloudChain:
    """Reliable, idempotent chain writes over a `MnembookClient`. Construct with `connect()` (live) or
    wrap an existing client (tests inject a fake). Every method returns a `TxResult`."""

    def __init__(self, client: MnembookClient) -> None:
        self._c = client

    @classmethod
    def connect(cls, rpc: Any, *, auto_sign: bool = True, approver: Any = None) -> "CloudChain":
        """Connect to the chain RPC. `rpc` is a ws(s) URL or an ORDERED fallback list (node loopback /
        reachable endpoint first, gateway last). `auto_sign=True` for a cloud session executing an
        operator-approved action; pass `approver` for a manual per-extrinsic gate."""
        return cls(_connect(rpc, auto_sign=auto_sign, approver=approver))

    @property
    def client(self) -> MnembookClient:
        return self._c

    # -- the read a payment rests on --
    def _free_balance(self, addr: str) -> int:
        """`addr`'s free balance. An account the chain does not know reads as 0; anything that is not a balance
        RAISES. A failed read must never pass for an empty account: the whole amount would be paid again."""
        try:
            acct = self._c._client.query("System", "Account", [addr])  # noqa: SLF001 — the read surface
            return int(getattr(acct, "value", acct)["data"]["free"])
        except Exception as e:  # noqa: BLE001
            raise ChainError(f"could not read the balance of {addr} ({type(e).__name__}): nothing was sent") from e

    # -- idempotent seat primitives (each captures the tx hash) --
    def ensure_scribe(self, node: str, *, signer: Any) -> TxResult:
        """`node` in the global scribe set — the prerequisite for ANY channel actant/listener add.
        Idempotent: a pallet 'already a scribe' error is a SKIP (the post-condition holds). The set is READ
        first (decision 11): a parked sudo step must see it is done on a re-run, not park again. An unreadable
        set falls through to the write, as before."""
        try:
            if self._c.is_node_in_scribe_set(node):
                return _tx("force_add_node_to_scribe_set", None, skipped=True)
        except Exception:  # noqa: BLE001, S110 — unknown membership ⇒ take the write path (the chain says "already")
            pass
        try:
            return _tx("force_add_node_to_scribe_set", self._c.force_add_scribe(node, signer=signer))
        except ChainError as e:
            if _is_already(e):
                return _tx("force_add_node_to_scribe_set", None, skipped=True)
            raise

    def ensure_funded(self, dest: str, min_plancks: int, *, signer: Any) -> TxResult:
        """`dest` holds at least `min_plancks` free balance (a fresh 0-balance address must be funded
        before channel ACL adds, else `InvalidNode`). Idempotent: already-funded → SKIP; else transfer
        exactly the shortfall (keep-alive). An unreadable balance RAISES, nothing sent."""
        free = self._free_balance(dest)
        if free >= min_plancks:
            return _tx("transfer_keep_alive", None, skipped=True)
        park = getattr(signer, "park", None)
        if callable(park):           # decision 11: parked with its post-condition, so the Archivist sees it done
            park("Balances", "transfer_keep_alive", {"dest": dest, "value": int(min_plancks - free)}, sudo=False,
                 expect={"free_at_least": int(min_plancks)})
        return _tx("transfer_keep_alive", self._c.transfer(dest, min_plancks - free, signer=signer))

    def create_channel(self, configurator: str, *, signer: Any) -> tuple[int, TxResult]:
        """Create a channel (a mnembook); returns `(channel_id, TxResult)`. NOT idempotent — a retry
        creates a SECOND channel, so the caller must guard re-drive (e.g. record the channel_id before
        the next step and skip creation if present)."""
        cid = self._c.create_channel(configurator, signer=signer)
        return cid, _tx("channel_added", self._c.last_receipt)

    def ensure_actant(self, channel_id: int, addr: str, *, signer: Any) -> TxResult:
        """`addr` is an actant (write) of the channel. Idempotent: already-seated → SKIP."""
        if addr in (self._c.channel_actants(channel_id) or []):
            return _tx("node_added_to_channel_actant_set", None, skipped=True)
        return _tx("node_added_to_channel_actant_set", self._c.add_actant(channel_id, addr, signer=signer))

    def ensure_listener(self, channel_id: int, addr: str, *, signer: Any) -> TxResult:
        """`addr` is a listener (read) of the channel. Idempotent: already-a-listener → SKIP."""
        if self._c.is_listener(channel_id, addr):
            return _tx("node_added_to_channel_listener_set", None, skipped=True)
        return _tx("node_added_to_channel_listener_set", self._c.add_listener(channel_id, addr, signer=signer))

    def seat(self, node: str, channel_id: int, *, tier: str, funder: Any, configurator: Any,
             fund_plancks: int) -> list[TxResult]:
        """The composite SEAT sequence in the chain-enforced order (`mnem-chain-acl`): whitelist +
        fund (so the node exists on-chain) BEFORE the configurator ACL grant. `tier` is 'writer'
        (actant, read+write) or 'reader' (listener only). Returns the ordered `TxResult`s (post ALL
        their hashes with the book update). Idempotent throughout — safe to re-drive.

        Keys: `funder` signs the whitelist (sudo) + transfer; `configurator` signs the ACL grant.
        On the collapsed-key tenant they are the same keypair."""
        out = [self.ensure_scribe(node, signer=funder),
               self.ensure_funded(node, fund_plancks, signer=funder)]
        if tier == "writer":
            out.append(self.ensure_actant(channel_id, node, signer=configurator))
        out.append(self.ensure_listener(channel_id, node, signer=configurator))
        return out
