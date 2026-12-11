"""Bind an account's quantum-safe signing key on a Metarium chain (runtime 109, `pallet-pq-keys`).

Post-quantum plan Q2.3, Phase B; the post-quantum rehearsal plan step 3. The pallet
(MetariumProject/Metarium `templates/solochain/pallets/pq-keys`, 7c356629) lets an account attach an
ML-DSA-87 key to its SAME address. This module builds what it signs and drives the four calls:

- `bind`: the new key's ML-DSA-87 proof of possession AND the account's own sr25519 signature, both over the
  `bind` statement (Root can dispatch as any account with `sudo_as`; the owner's own signature is what makes
  a bind the owner's act).
- `rotate`: the bound key hands over to a new one (its signature over `rotate`, the new key's over `bind`).
- `revoke`: the bound key's signature over `revoke`.
- `verify`: read-only, the chain's binding is this key.

DRY RUNS SEND NO AUTHORIZATION: the fee is estimated over placeholder signatures of the real lengths, and the
real proof, owner signature and bound-key signatures are made only when the call is submitted. A real
`revoke` signature handed to an RPC node for a fee query would otherwise be replayable until the epoch moves.

THE KEY (decisions D11/D12, 6 December 2026: "lets do seperate 24 word seed"): the ML-DSA-87 key is
derived from a SEPARATE 24-word seed, never from the account's own phrase, exactly as `content.pqkeys`
derives it from any phrase: sr25519 mini secret of the PQ words -> HKDF -> FIPS 204 keygen. `PqSigner`
refuses the account's own words and refuses anything shorter than 24 words.

THE STATEMENTS are SCALE, as the pallet's `bind_message` / `rotate_message` / `revoke_message` build them, signed
under the FIPS 204 context `metarium/pq-keys/v1`:

    bind    (b"bind",   genesis, who, scheme, epoch, blake2_256(pk))
    rotate  (b"rotate", genesis, who, epoch, old_pk_hash, new_scheme, new_pk_hash)
    revoke  (b"revoke", genesis, who, epoch, pk_hash)

`b"…"` is a SCALE byte string (compact length + bytes), `genesis` and `who` 32 bytes, `scheme` one byte
(0 = ML-DSA-87), `epoch` a little-endian u32: the account's current `PqKeys::Epochs`, which goes up on every
bind, rotate and revoke, so each statement works once.

Secrets: every function takes keys in memory and returns nothing secret; the CLI (`ops/pq-bind.py`) reads
them from stdin only.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

from . import pqkeys

#: The FIPS 204 context string the pallet verifies every signature under.
CONTEXT = b"metarium/pq-keys/v1"
#: `PqScheme::MlDsa87`, its one-byte SCALE index, and the name substrate-interface composes it by.
SCHEME_MLDSA87 = 0
SCHEME_NAME = "MlDsa87"
PALLET = "PqKeys"
PQ_WORDS = 24


class PqBindError(RuntimeError):
    """A bind/rotate/revoke that must not go ahead, or a chain answer that does not match. Never carries a secret."""


def blake2_256(data: bytes) -> bytes:
    return hashlib.blake2b(bytes(data), digest_size=32).digest()


def _sbytes(b: bytes) -> bytes:
    if len(b) >= 64:
        raise ValueError("statement tags are short")
    return bytes([len(b) << 2]) + b


def _u32(n: int) -> bytes:
    if not 0 <= int(n) < 2**32:
        raise ValueError(f"epoch {n} is not a u32")
    return int(n).to_bytes(4, "little")


def _b32(name: str, value: bytes) -> bytes:
    value = bytes(value)
    if len(value) != 32:
        raise ValueError(f"{name} must be 32 bytes, got {len(value)}")
    return value


def bind_statement(genesis: bytes, who: bytes, epoch: int, pk_hash: bytes, scheme: int = SCHEME_MLDSA87) -> bytes:
    """What the new key and the account both sign for `bind` (and the new key for `rotate`)."""
    return (_sbytes(b"bind") + _b32("genesis", genesis) + _b32("who", who) + bytes([scheme]) + _u32(epoch)
            + _b32("pk_hash", pk_hash))


def rotate_statement(genesis: bytes, who: bytes, epoch: int, old_pk_hash: bytes, new_pk_hash: bytes,
                     new_scheme: int = SCHEME_MLDSA87) -> bytes:
    """What the BOUND key signs to hand over to a new key."""
    return (_sbytes(b"rotate") + _b32("genesis", genesis) + _b32("who", who) + _u32(epoch)
            + _b32("old_pk_hash", old_pk_hash) + bytes([new_scheme]) + _b32("new_pk_hash", new_pk_hash))


def revoke_statement(genesis: bytes, who: bytes, epoch: int, pk_hash: bytes) -> bytes:
    """What the BOUND key signs to remove the binding."""
    return (_sbytes(b"revoke") + _b32("genesis", genesis) + _b32("who", who) + _u32(epoch)
            + _b32("pk_hash", pk_hash))


def _normal(words: str) -> str:
    return " ".join(str(words or "").split())


def mini_secret(words: str) -> bytes:
    """The 32-byte sr25519 mini secret of a BIP-39 phrase (what every derived identity key starts from).
    Raises ValueError on a phrase whose checksum fails."""
    from substrateinterface import Keypair  # noqa: PLC0415
    words = _normal(words)
    if not Keypair.validate_mnemonic(words):
        raise ValueError("the PQ words are not a valid BIP-39 phrase")
    seed = Keypair.create_from_mnemonic(words).seed_hex
    seed = bytes.fromhex(seed[2:] if isinstance(seed, str) and seed.startswith("0x") else seed) \
        if isinstance(seed, str) else bytes(seed)
    return _b32("mini secret", seed)


def sr25519_public(words: str) -> bytes:
    """The sr25519 public key (= AccountId32) the words would give as an account."""
    from substrateinterface import Keypair  # noqa: PLC0415
    return bytes(Keypair.create_from_mnemonic(_normal(words)).public_key)


@dataclass(frozen=True)
class PqSigner:
    """An ML-DSA-87 key from a separate 24-word seed. `repr` never shows the private seed."""
    _private: bytes
    public: bytes

    def __repr__(self) -> str:
        return f"PqSigner(pk_hash=0x{self.pk_hash.hex()[:16]}…)"

    @property
    def pk_hash(self) -> bytes:
        return blake2_256(self.public)

    def sign(self, message: bytes) -> bytes:
        return pqkeys.sign(self._private, message, context=CONTEXT)

    @classmethod
    def from_words(cls, pq_words: str, *, account_words: Optional[str] = None,
                   account_public: Optional[bytes] = None) -> "PqSigner":
        """The key the PQ words give. Refuses fewer than 24 words (D8/D11: the point is level 5) and refuses
        the account's own seed (D11: a SEPARATE seed), compared by KEY: the sr25519 public key the PQ words
        give must not be the account's (`account_public`), so a //URI account and any spelling are covered."""
        words = _normal(pq_words)
        if len(words.split()) != PQ_WORDS:
            raise PqBindError(f"the PQ words must be a separate {PQ_WORDS}-word phrase")
        seed = mini_secret(words)
        if account_words is not None and words == _normal(account_words):
            raise PqBindError("the PQ words are the account's own phrase; the plan (D11) needs a separate seed")
        if account_public is not None and sr25519_public(words) == bytes(account_public):
            raise PqBindError("the PQ words are the account's own seed; the plan (D11) needs a separate seed")
        private, public = pqkeys.derive_signing_keypair(seed)
        return cls(private, public)


# ---- the chain side (a substrate-interface SubstrateInterface) ----------------------------------------

def _account_bytes(ss58: str) -> bytes:
    from scalecodec.utils.ss58 import ss58_decode  # noqa: PLC0415
    return bytes.fromhex(ss58_decode(ss58))


@dataclass
class ChainState:
    genesis: bytes
    spec_name: str
    spec_version: int
    binding_open: bool
    epoch: int
    binding: Optional[dict]          # {"scheme", "pk_hash", "bound_at"} or None
    free: int

    def bound_hash(self) -> Optional[bytes]:
        if not self.binding:
            return None
        h = self.binding["pk_hash"]
        return bytes.fromhex(h[2:] if isinstance(h, str) and h.startswith("0x") else h) if isinstance(h, str) else bytes(h)


def read_state(s: Any, ss58: str) -> ChainState:
    """Read-only: everything a bind needs to know about `ss58` on this chain. Refuses a chain without PqKeys."""
    rv = s.rpc_request("state_getRuntimeVersion", [])["result"]
    if s.get_metadata().get_metadata_pallet(PALLET) is None:
        raise PqBindError(f"{rv['specName']} {rv['specVersion']} has no {PALLET} pallet (needs runtime 109)")
    genesis = bytes.fromhex(s.get_block_hash(0)[2:])
    acct = s.query("System", "Account", [ss58]).value or {}
    return ChainState(genesis=genesis, spec_name=rv["specName"], spec_version=rv["specVersion"],
                      binding_open=bool(s.query(PALLET, "BindingOpen").value),
                      epoch=int(s.query(PALLET, "Epochs", [ss58]).value or 0),
                      binding=s.query(PALLET, "Bindings", [ss58]).value,
                      free=int((acct.get("data") or {}).get("free") or 0))


def _hex(b: bytes) -> str:
    return "0x" + bytes(b).hex()


ZERO_SIG = "0x" + "00" * pqkeys.MLDSA87_SIG_LEN
ZERO_SR25519 = {"Sr25519": "0x" + "00" * 64}


def _fee(s: Any, keypair: Any, call_name: str, placeholder_params: dict) -> int:
    """The fee for a call of this shape, estimated over PLACEHOLDER signatures of the real lengths: the fee
    query sends the call to the RPC node, and a real proof or revoke signature sent there would be a usable
    authorization in someone else's hands until the epoch moves. Refuses when the node returns no fee."""
    info = s.get_payment_info(s.compose_call(PALLET, call_name, placeholder_params), keypair) or {}
    fee = info.get("partialFee", info.get("partial_fee"))                  # substrate-interface 1.7: partialFee
    if fee is None:
        raise PqBindError(f"the node returned no fee estimate for {call_name} ({sorted(info)})")
    return int(fee)


def _submit(s: Any, keypair: Any, call_name: str, params: dict) -> dict:
    """Sign + submit the REAL call and wait for inclusion. A failed dispatch raises with the module error."""
    call = s.compose_call(PALLET, call_name, params)
    r = s.submit_extrinsic(s.create_signed_extrinsic(call=call, keypair=keypair), wait_for_inclusion=True)
    if not r.is_success:
        e = r.error_message
        raise PqBindError(f"{call_name} failed in {r.block_hash}: {e.get('name') if isinstance(e, dict) else e}")
    return {"submitted": True, "block_hash": r.block_hash, "extrinsic_hash": r.extrinsic_hash}


def bind(s: Any, keypair: Any, signer: PqSigner, *, submit: bool = False) -> dict:
    """Bind `signer`'s key to `keypair`'s account. Checks first (binding open, account unbound, a balance for
    the fee); with `submit=False` it stops after the fee estimate and signs nothing on chain."""
    st = read_state(s, keypair.ss58_address)
    if not st.binding_open:
        raise PqBindError("new bindings are closed on this chain")
    if st.binding:
        raise PqBindError("this account already has a bound key; replace it with rotate")
    msg = bind_statement(st.genesis, keypair.public_key, st.epoch, signer.pk_hash)
    fee = _fee(s, keypair, "bind", {"scheme": SCHEME_NAME, "pk": _hex(signer.public), "proof": ZERO_SIG,
                                    "owner_signature": ZERO_SR25519})
    if st.free < fee:
        raise PqBindError(f"the account holds {st.free} and the bind costs about {fee}: fund it first")
    out: dict = {"submitted": False}
    if submit:                                   # the only place the real proof and owner signature are made
        out = _submit(s, keypair, "bind", {"scheme": SCHEME_NAME, "pk": _hex(signer.public),
                                           "proof": _hex(signer.sign(msg)),
                                           "owner_signature": {"Sr25519": _hex(keypair.sign(msg))}})
    out.update(fee=fee, epoch=st.epoch, pk_hash=_hex(signer.pk_hash), statement_hash=_hex(blake2_256(msg)))
    if submit:
        after = read_state(s, keypair.ss58_address)
        if after.bound_hash() != signer.pk_hash or after.epoch != st.epoch + 1:
            raise PqBindError("bind was included but the chain's binding is not this key")
    return out


def rotate(s: Any, keypair: Any, old: PqSigner, new: PqSigner, *, submit: bool = False) -> dict:
    """Hand the account's binding from `old` (must be the bound key) to `new`."""
    st = read_state(s, keypair.ss58_address)
    if st.bound_hash() != old.pk_hash:
        raise PqBindError("the old PQ words are not this account's bound key")
    if new.pk_hash == old.pk_hash:
        raise PqBindError("the new PQ words give the key already bound")
    rot = rotate_statement(st.genesis, keypair.public_key, st.epoch, old.pk_hash, new.pk_hash)
    pop = bind_statement(st.genesis, keypair.public_key, st.epoch, new.pk_hash)
    shape = {"old_pk": _hex(old.public), "new_scheme": SCHEME_NAME, "new_pk": _hex(new.public)}
    fee = _fee(s, keypair, "rotate", {**shape, "old_signature": ZERO_SIG, "new_proof": ZERO_SIG})
    if st.free < fee:
        raise PqBindError(f"the account holds {st.free} and the rotate costs about {fee}: fund it first")
    out: dict = {"submitted": False}
    if submit:
        out = _submit(s, keypair, "rotate", {**shape, "old_signature": _hex(old.sign(rot)),
                                             "new_proof": _hex(new.sign(pop))})
    out.update(fee=fee, epoch=st.epoch, pk_hash=_hex(new.pk_hash))
    if submit and read_state(s, keypair.ss58_address).bound_hash() != new.pk_hash:
        raise PqBindError("rotate was included but the chain's binding is not the new key")
    return out


def revoke(s: Any, keypair: Any, bound: PqSigner, *, submit: bool = False) -> dict:
    """Remove the account's binding; `bound` must be the bound key."""
    st = read_state(s, keypair.ss58_address)
    if st.bound_hash() != bound.pk_hash:
        raise PqBindError("these PQ words are not this account's bound key")
    msg = revoke_statement(st.genesis, keypair.public_key, st.epoch, bound.pk_hash)
    fee = _fee(s, keypair, "revoke", {"pk": _hex(bound.public), "signature": ZERO_SIG})
    if st.free < fee:
        raise PqBindError(f"the account holds {st.free} and the revoke costs about {fee}: fund it first")
    out: dict = {"submitted": False}
    if submit:
        out = _submit(s, keypair, "revoke", {"pk": _hex(bound.public), "signature": _hex(bound.sign(msg))})
    out.update(fee=fee, epoch=st.epoch)
    if submit and read_state(s, keypair.ss58_address).binding is not None:
        raise PqBindError("revoke was included but the account is still bound")
    return out


def verify(s: Any, ss58: str, signer: PqSigner) -> dict:
    """Read-only: is `signer`'s key the one bound to `ss58`?"""
    st = read_state(s, ss58)
    return {"bound": st.binding is not None, "matches": st.bound_hash() == signer.pk_hash, "epoch": st.epoch,
            "bound_at": (st.binding or {}).get("bound_at"), "pk_hash": _hex(signer.pk_hash)}
