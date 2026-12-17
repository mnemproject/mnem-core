"""K2 — keyring escrow: every book key, sealed under ONE home key, filed on chain beside the keyring's owner.

Before K2 a book's content key lived only in the custodian keyring (Secret Manager, vault, the off-system
backup); the chain held a custody pointer, never the key, so a tap disk did not recover a book and the
off-chain backup had to be refreshed every time a book was minted. K2
puts the keyring itself on chain, in TWO levels:

  * the HOME key is the content key of the custodian's own principal book (`PrincipalChannelOf(custodian)`:
    ch1 on a single-authority tenant, ch3 on a two-authority one). Every OTHER book key is sealed under it
    (`crypto.seal`, ChaCha20-Poly1305) and filed in the home book at `/keyring/escrow/<aa>/<bb>/<book>.yobj`.
  * the home key itself is granted ONCE to the X25519 key DERIVED from the custodian's recovery words (K1,
    `keywrap.derive_recipient_keypair`), as an ordinary `keygrants` leaf at `/keyring/self/<home>.yobj`.
    From mnem-core 0.24.0 (post-quantum build plan N1b, design PD1/PD7 point 2) the grant goes to the custodian's
    PQ SEED instead: `EscrowConfig.from_pq_seed` carries the PQ seed's hybrid (X25519 + ML-KEM-1024) public key,
    and the home grant is written v2 to it (`keygrants.add_grant(..., hybrid_public=...)`). It opens with the
    PQ-seed bundle (`recovery_keypair_from_pq_seed`); a v1 home grant written before keeps opening as it did.
    `home_grant_yobj` refuses to add a v1 grant to a leaf that already holds a v2 one (see there).

So either the home key (already on the off-system backup, and it never changes when a book is minted) or the
custodian's words open the whole keyring. A custodian change files ONE new grant of the home key; no escrow
entry is re-sealed. Irreplaceable chain seeds (a validator's session seed) ride the same home key as
`/secrets/escrow/<name>.yobj`.

EVERY LEAF HERE IS FILED PUBLIC and carries ciphertext only. Public is deliberate, not a shortcut: a SEALED
record is decrypted for index projection (its fields become row facts), and a raw key must never be one of
them. The AEAD seal inside the leaf is the security boundary; the context binds each entry to its home book
and its book (or its chain and its name), so an entry cannot be replayed as another book's key.

This module is the PURE half (paths, types, seal/open, the home grant, `open_keyring`). The stack wiring
(`Stack.mint_book_key` → `flush_escrow`) lives in `bootstrap.stack`. Nothing here logs or returns a key except
the explicit open functions, whose callers own what happens to it.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Optional

from . import keygrants
from .crypto import seal, unseal
from .keywrap import KEY_LEN, MAGIC_V2, PUB_V2_LEN, WRAP_SCHEME_V2, derive_recipient_keypair

ESCROW_FOLDER = "/keyring/escrow"
SELF_GRANT_FOLDER = "/keyring/self"
SECRET_FOLDER = "/secrets/escrow"

ESCROWED_KEY_YTYPE = "/ytypes/escrowed_key/"
ESCROWED_SECRET_YTYPE = "/ytypes/escrowed_secret/"

#: The `escrowed_key.purpose` of a book content key — the SAME word `keygrants.CONTENT_KEY_PURPOSE` and the
#: vault use, so a key is matched back to what it unlocks one way everywhere.
CONTENT_KEY_PURPOSE = keygrants.CONTENT_KEY_PURPOSE

_SHARD_LEVELS, _SHARD_WIDTH = 2, 2
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

ESCROWED_KEY_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.0.0",
    "$role": "type-definition", "name": "escrowed_key", "label": "Escrowed Key",
    "description": "Book-local: one book's content key, sealed under the HOME key (the content key of "
                   "the book this leaf lives in) with the context mnem-keyring-escrow:<home>:<book>. "
                   "Cleartext yObj, ciphertext payload; only a holder of the home key recovers the key.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"book_uuid": {"type": "string"}, "home_book_uuid": {"type": "string"},
                              "purpose": {"type": "string"}, "sealed": {"type": "string"}},
               "required": ["book_uuid", "home_book_uuid", "purpose", "sealed"]},
}

ESCROWED_SECRET_TYPE_DOC = {
    "$schema": "https://yettagam.net/ytype/1.0.1/schema.json", "$version": "1.0.0",
    "$role": "type-definition", "name": "escrowed_secret", "label": "Escrowed Secret",
    "description": "Book-local: an irreplaceable chain seed (e.g. a validator's session seed), sealed "
                   "under the HOME key with the context mnem-secret-escrow:<genesis>:<name>. Neither the "
                   "plaintext nor its hash is recorded.",
    "kind": "concrete", "final": False, "singleton": False, "inherits_from": ["/ytypes/base/"],
    "schema": {"type": "object",
               "properties": {"secret_name": {"type": "string"}, "purpose": {"type": "string"},
                              "home_book_uuid": {"type": "string"}, "sealed": {"type": "string"}},
               "required": ["secret_name", "purpose", "home_book_uuid", "sealed"]},
}


class EscrowError(Exception):
    """An escrow entry that does not open (wrong home key, wrong context, tampered) or is malformed."""


# ---- paths -----------------------------------------------------------------------------------------------

def _safe(value: str, what: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise ValueError(f"escrow {what} {value!r} is not a single safe path component")
    return value


def _shard(key: str) -> str:
    n = _SHARD_LEVELS * _SHARD_WIDTH
    padded = key if len(key) >= n else (key + "0" * n)[:n]
    return "/".join(padded[i * _SHARD_WIDTH:(i + 1) * _SHARD_WIDTH] for i in range(_SHARD_LEVELS))


def escrow_leaf_path(book_uuid: str) -> str:
    """`/keyring/escrow/<aa>/<bb>/<book_uuid>.yobj` — sharded by the book uuid so the folder stays bounded."""
    book_uuid = _safe(book_uuid, "book_uuid")
    return f"{ESCROW_FOLDER}/{_shard(book_uuid.replace('-', ''))}/{book_uuid}.yobj"


def home_grant_path(home_book_uuid: str) -> str:
    """`/keyring/self/<home_book_uuid>.yobj` — the home key's grant to the custodian's words-derived key. Its
    stem is the book it grants, so every keyring reader (`keygrants.select_grants_paths`) already reads it."""
    return f"{SELF_GRANT_FOLDER}/{_safe(home_book_uuid, 'home_book_uuid')}.yobj"


def secret_leaf_path(name: str) -> str:
    return f"{SECRET_FOLDER}/{_safe(name, 'secret name')}.yobj"


def book_of_escrow_path(path: str) -> Optional[str]:
    """The book uuid an escrow leaf is for (its stem), or None when `path` is not under the escrow folder."""
    p = str(path)
    if not p.startswith(ESCROW_FOLDER + "/") or not p.endswith(".yobj"):
        return None
    return p.rsplit("/", 1)[-1][:-5]


# ---- contexts --------------------------------------------------------------------------------------------

def _key_context(home_book_uuid: str, book_uuid: str) -> bytes:
    return f"mnem-keyring-escrow:{home_book_uuid}:{book_uuid}".encode("utf-8")


def _secret_context(genesis: str, name: str) -> bytes:
    return f"mnem-secret-escrow:{str(genesis).lower()}:{name}".encode("utf-8")


# ---- escrowed book keys ----------------------------------------------------------------------------------

def escrow_key_yobj(book_uuid: str, book_key: bytes, *, home_book_uuid: str, home_key: bytes) -> dict:
    """The `escrowed_key` yObj for one book. `book_key` is sealed under `home_key`; neither is recorded."""
    if book_uuid == home_book_uuid:
        raise ValueError("the home key is never escrowed under itself — it is granted to the custodian's "
                         "words-derived key instead (home_grant_yobj)")
    sealed = seal(bytes(book_key), bytes(home_key), context=_key_context(home_book_uuid, book_uuid))
    return {
        "ytype": ESCROWED_KEY_YTYPE, "ytype_label": "Escrowed Key",
        "name": f"escrowed-key-{book_uuid[:8]}", "label": f"escrowed key for {book_uuid[:8]}…",
        "description": f"content key of book {book_uuid}, sealed under the home key of {home_book_uuid}",
        "uuid": book_uuid, "graph": [],
        "book_uuid": book_uuid, "home_book_uuid": home_book_uuid,
        "purpose": CONTENT_KEY_PURPOSE, "sealed": sealed.hex(),
    }


def open_escrowed_key(yobj: dict, *, home_book_uuid: str, home_key: bytes,
                      book_uuid: Optional[str] = None) -> bytes:
    """The book key inside an `escrowed_key` yObj. Raises `EscrowError` if it was escrowed under another home,
    is malformed, or does not open (wrong home key / tampered / replayed as another book).

    `book_uuid` = the book the CALLER is opening it FOR (the leaf's path stem). Pass it whenever the entry was
    found by path: a leaf copied verbatim under another book's path names its own book in the yObj and would
    otherwise open — to the WRONG book's key, filed under the path's book. A mismatch refuses."""
    if not isinstance(yobj, dict) or yobj.get("ytype") != ESCROWED_KEY_YTYPE:
        raise EscrowError("not an escrowed_key yObj")
    if book_uuid is not None and yobj.get("book_uuid") != book_uuid:
        raise EscrowError(f"the escrow leaf for {book_uuid} names book {yobj.get('book_uuid')!r} — refused "
                          f"(a replayed entry)")
    book_uuid = yobj.get("book_uuid")
    if yobj.get("home_book_uuid") != home_book_uuid or not book_uuid:
        raise EscrowError(f"escrowed key for {book_uuid!r} names home {yobj.get('home_book_uuid')!r}, "
                          f"not {home_book_uuid!r}")
    try:
        return unseal(bytes.fromhex(yobj["sealed"]), bytes(home_key),
                      context=_key_context(home_book_uuid, book_uuid))
    except Exception as exc:  # noqa: BLE001 — DecryptionError / bad hex / bad key length, all one answer
        raise EscrowError(f"escrowed key for {book_uuid} does not open with this home key") from exc


# ---- escrowed secrets ------------------------------------------------------------------------------------

def escrow_secret_yobj(name: str, secret: bytes, *, purpose: str, genesis: str, home_book_uuid: str,
                       home_key: bytes) -> dict:
    """The `escrowed_secret` yObj for one irreplaceable seed. Bound to this chain (`genesis`) and this name."""
    name = _safe(name, "secret name")
    if not purpose:
        raise ValueError("an escrowed secret needs a purpose (e.g. validator-session-seed)")
    if not genesis:
        raise ValueError("an escrowed secret needs the chain genesis (it binds the seal to this chain)")
    sealed = seal(bytes(secret), bytes(home_key), context=_secret_context(genesis, name))
    return {
        "ytype": ESCROWED_SECRET_YTYPE, "ytype_label": "Escrowed Secret",
        "name": f"escrowed-secret-{name}", "label": f"escrowed secret {name}",
        "description": f"{purpose} {name!r}, sealed under the home key of {home_book_uuid}",
        "uuid": _secret_uuid(genesis, name), "graph": [],
        "secret_name": name, "purpose": purpose, "home_book_uuid": home_book_uuid, "sealed": sealed.hex(),
    }


def _secret_uuid(genesis: str, name: str) -> str:
    import uuid
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"mnem-secret-escrow:{str(genesis).lower()}:{name}"))


def open_escrowed_secret(yobj: dict, *, genesis: str, home_key: bytes) -> bytes:
    if not isinstance(yobj, dict) or yobj.get("ytype") != ESCROWED_SECRET_YTYPE:
        raise EscrowError("not an escrowed_secret yObj")
    name = yobj.get("secret_name") or ""
    try:
        return unseal(bytes.fromhex(yobj["sealed"]), bytes(home_key), context=_secret_context(genesis, name))
    except Exception as exc:  # noqa: BLE001
        raise EscrowError(f"escrowed secret {name!r} does not open with this home key on this chain") from exc


# ---- the home grant (the one asymmetric seal) ------------------------------------------------------------

def recovery_public_from_seed(seed: bytes) -> bytes:
    """The custodian's words-derived X25519 PUBLIC key. The private half is discarded here."""
    _priv, pub = derive_recipient_keypair(bytes(seed))
    return pub


def recovery_keypair_from_seed(seed: bytes) -> "tuple[bytes, bytes]":
    """(private, public) — for the RECOVERY side only (the drill, the restore flow). Never call at mint."""
    return derive_recipient_keypair(bytes(seed))


def seed_of(signer: Any) -> bytes:
    """The sr25519 mini secret of a substrate `Keypair` built from a mnemonic (`seed_hex`, bytes or hex str).
    Raises if the signer carries none — a key not built from recovery words cannot be recovered from them."""
    s = getattr(signer, "seed_hex", None)
    if isinstance(s, str):
        s = bytes.fromhex(s[2:] if s.startswith("0x") else s)
    if not isinstance(s, (bytes, bytearray)) or len(s) != 32:
        raise ValueError("escrow needs the custodian signer built from its recovery words (a Keypair with a 32-byte "
                         "mini secret, `seed_hex`); this signer has none, so its words could not recover the "
                         "keyring. Build it with Keypair.create_from_mnemonic, or pass recovery_public "
                         "explicitly (the words-derived X25519 public key).")
    return bytes(s)


def recovery_keypair_from_pq_seed(pq_seed) -> "tuple[bytes, bytes]":
    """(96-byte private bundle, 32-byte X25519 public) of the custodian's PQ seed (its 32-byte mini secret or its 24
    PQ words): what opens a v2 home grant, and the key the grant map is keyed by. RECOVERY side only (the drill, the
    restore flow); a mint site holds only the public half (`EscrowConfig.from_pq_seed`)."""
    from .pq_seed import derive_pq_identity
    ident = derive_pq_identity(pq_seed)
    return ident.private_bundle, ident.x25519_public


def recovery_hybrid_public_from_pq_seed(pq_seed) -> bytes:
    """The custodian's PQ-seed hybrid PUBLIC key (1600 bytes: X25519 || ML-KEM-1024). No private half is returned."""
    from .pq_seed import derive_pq_identity
    return derive_pq_identity(pq_seed).public_bundle


def holds_v2_grant(grants_yobj: Optional[dict]) -> bool:
    """True when a `keygrants` leaf holds any post-quantum (v2) grant: its `schemes` map records one, or a wrapped
    key carries the v2 magic (a leaf whose `schemes` a careless writer dropped still counts; a v1 blob matching the
    magic by chance, about once in 2**32, only errs toward refusing)."""
    if not isinstance(grants_yobj, dict):
        return False
    schemes = grants_yobj.get("schemes")
    if isinstance(schemes, dict) and WRAP_SCHEME_V2 in schemes.values():
        return True
    grants = grants_yobj.get("grants")
    if not isinstance(grants, dict):
        return False
    for wrapped in grants.values():
        try:
            if bytes.fromhex(str(wrapped)).startswith(MAGIC_V2):
                return True
        except ValueError:
            continue
    return False


def _hex_or_bytes32(value: Any) -> Optional[bytes]:
    """32 bytes from bytes-like or hex text (any case, optional 0x / 0X, surrounding whitespace), else None."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        b = bytes(value)
        return b if len(b) == 32 else None
    if isinstance(value, str):
        t = value.strip()
        if t[:2] in ("0x", "0X"):
            t = t[2:]
        try:
            b = bytes.fromhex(t)
        except ValueError:
            return None
        return b if len(b) == 32 else None
    return None


def _signer_seed(signer: Any) -> Optional[bytes]:
    """The signer's 32-byte sr25519 mini secret (`seed_hex`, in any spelling), or None."""
    return _hex_or_bytes32(getattr(signer, "seed_hex", None))


def _signer_public(signer: Any) -> Optional[bytes]:
    """The signer's 32-byte sr25519 public key (`public_key`, in any spelling), or None."""
    return _hex_or_bytes32(getattr(signer, "public_key", None))


def home_grant_yobj(home_book_uuid: str, home_key: bytes, recovery_public: bytes,
                    existing: Optional[dict] = None, *, hybrid_public: Optional[bytes] = None) -> dict:
    """The `keygrants` leaf granting the home key to `recovery_public`. Extends an `existing` leaf (a previous
    custodian's grant stays until it is retired on purpose), keeping its `schemes` map (`keygrants.add_grant`
    copies it), so an earlier v2 grant is still read as v2 after the rewrite.

    With `hybrid_public` (the custodian's 1600-byte PQ-seed hybrid key, whose X25519 half is `recovery_public`;
    `EscrowConfig.from_pq_seed` holds both, so prefer `EscrowConfig.home_grant_yobj`) the grant is sealed v2.
    Without it the grant is v1, and that is REFUSED when `existing` already holds a v2 grant: the grant map is keyed
    by the recipient key, so a call site still on `EscrowConfig.from_signer` (an account-seed X25519 key, another map
    key) would otherwise add a second, v1 home grant beside the post-quantum one, and a harvest of that one grant
    opens every book key escrowed under the home key (design PD7 point 2). The refusal turns a missed call site into
    an error."""
    base = existing if existing is not None else keygrants.empty_grants(home_book_uuid)
    if base.get("book_uuid") != home_book_uuid:
        raise ValueError(f"grants leaf is for {base.get('book_uuid')!r}, not the home book {home_book_uuid!r}")
    if hybrid_public is None and holds_v2_grant(base):
        raise EscrowError(
            f"refused: the home-grant leaf of {home_book_uuid} already holds a post-quantum (v2) grant, and this call "
            f"would add a v1 (X25519-only) grant of the home key beside it. Build the escrow config with "
            f"EscrowConfig.from_pq_seed (not from_signer) and write the grant with EscrowConfig.home_grant_yobj.")
    return keygrants.add_grant(base, bytes(home_key), bytes(recovery_public), hybrid_public=hybrid_public)


def open_home_key(grant_yobj: dict, recovery_private: bytes, recovery_public: bytes) -> bytes:
    try:
        return keygrants.unwrap_content_key(grant_yobj, recovery_private, recovery_public)
    except Exception as exc:  # noqa: BLE001
        raise EscrowError("the home key's grant does not open with this recovery key") from exc


# ---- configuration (what a minting stack needs) ----------------------------------------------------------

@dataclass(frozen=True)
class EscrowConfig:
    """What a minting stack needs to escrow: WHO the custodian is (its principal book is the home), the key
    that anchors the home book, and the custodian's recovery PUBLIC key (for the home grant): the 32-byte X25519
    key the grant map is keyed by and, from its PQ seed (`from_pq_seed`), the 1600-byte hybrid key the grant is
    sealed v2 to. Holds no private key: nothing at a mint site can open what it escrows."""

    custodian: str
    signer: Any
    recovery_public: bytes
    recovery_hybrid_public: Optional[bytes] = None

    def __post_init__(self) -> None:
        if not self.custodian:
            raise ValueError("EscrowConfig needs the custodian address")
        if not isinstance(self.recovery_public, (bytes, bytearray)) or len(self.recovery_public) != KEY_LEN:
            raise ValueError("EscrowConfig.recovery_public must be the 32-byte X25519 public key")
        h = self.recovery_hybrid_public
        if h is not None and (not isinstance(h, (bytes, bytearray)) or len(h) != PUB_V2_LEN
                              or bytes(h[:KEY_LEN]) != bytes(self.recovery_public)):
            raise ValueError("EscrowConfig.recovery_hybrid_public must be the 1600-byte hybrid key whose X25519 "
                             "half is recovery_public")

    @classmethod
    def from_pq_seed(cls, signer: Any, pq_seed, *, custodian: Optional[str] = None) -> "EscrowConfig":
        """The post-quantum config: the home grant goes v2 to the hybrid key of the custodian's PQ seed (its 32-byte
        mini secret or its 24 PQ words; design PD1), never to a key from the account's own words. `signer` still
        anchors the home book. Only public halves are kept.

        Refuses a PQ seed that is the signer's own account seed, by sr25519 PUBLIC KEY (as `pq_seed_enc_key_entry`
        and `pqbind.PqSigner.from_words` do), so any spelling of the same seed is refused: the PQ seed's sr25519
        public key must differ from the signer's `public_key` (bytes or hex, any case, with or without 0x), and the
        PQ mini secret from the signer's `seed_hex` (any spelling; equal mini secrets are equal key pairs). A signer
        from which neither a public key nor a seed can be read is REFUSED, never waved through. The public-key
        comparison needs substrate-interface (the chain extra); without it this raises rather than skip the check. Like `from_words`, it does not detect an account
        derived from the same words through a `//` path (a different key pair)."""
        addr = custodian or getattr(signer, "ss58_address", None)
        if not addr:
            raise ValueError("EscrowConfig.from_pq_seed: the signer has no ss58_address and no custodian given")
        from .pq_seed import _sr25519_public, pq_mini_secret
        mini = pq_mini_secret(pq_seed)
        own_seed, own_pub = _signer_seed(signer), _signer_public(signer)
        if own_seed is None and own_pub is None:
            raise ValueError("EscrowConfig.from_pq_seed: cannot read the signer's public key or seed, so the PQ seed "
                             "cannot be checked against the custodian's own account; refused")
        refused = ValueError("EscrowConfig.from_pq_seed: the PQ seed is the custodian's own account seed; the home "
                             "grant needs the SEPARATE PQ seed (design PD1)")
        if own_seed is not None and own_seed == mini:
            raise refused
        if own_pub is not None:
            try:
                pq_pub = _sr25519_public(mini)
            except ImportError as exc:
                raise ValueError("EscrowConfig.from_pq_seed needs substrate-interface (the chain extra) to compare "
                                 "public keys; refused") from exc
            if pq_pub == own_pub:
                raise refused
        hybrid = recovery_hybrid_public_from_pq_seed(mini)
        return cls(custodian=addr, signer=signer, recovery_public=hybrid[:KEY_LEN], recovery_hybrid_public=hybrid)

    def home_grant_yobj(self, home_book_uuid: str, home_key: bytes, existing: Optional[dict] = None) -> dict:
        """`home_grant_yobj` with this config's keys: v2 when it holds the PQ-seed hybrid key, else v1 (refused onto
        a leaf that already holds a v2 grant). Call sites should write the home grant through this."""
        return home_grant_yobj(home_book_uuid, home_key, self.recovery_public, existing,
                               hybrid_public=self.recovery_hybrid_public)

    @classmethod
    def from_signer(cls, signer: Any, *, custodian: Optional[str] = None) -> "EscrowConfig":
        """Derive everything from the custodian's mnemonic-built keypair (the custodian's automation has exactly this)."""
        addr = custodian or getattr(signer, "ss58_address", None)
        if not addr:
            raise ValueError("EscrowConfig.from_signer: the signer has no ss58_address and no custodian given")
        return cls(custodian=addr, signer=signer, recovery_public=recovery_public_from_seed(seed_of(signer)))

    def __repr__(self) -> str:   # never let a signer's repr wander into a log line
        return (f"EscrowConfig(custodian={self.custodian!r}, recovery_public={self.recovery_public.hex()[:12]}…, "
                f"hybrid={self.recovery_hybrid_public is not None})")


# ---- reading it all back ---------------------------------------------------------------------------------

def escrow_paths(paths: Iterable[str]) -> "dict[str, str]":
    """{book_uuid: path} for every escrow leaf in a walk's path list."""
    out = {}
    for p in paths:
        b = book_of_escrow_path(p)
        if b:
            out[b] = p
    return out


def read_escrow(book: Any) -> "tuple[dict, dict, dict]":
    """Read every escrow-related PUBLIC leaf of a loaded home book (a `Databook`/`TreeBook` with `walk` and
    `read_public`, or a TreeBook-like with `store`+`resolve`) → `(escrowed {book: yobj}, secrets {name: yobj},
    self_grants [yobj, …])`. Pure reads; opens nothing."""
    paths = [p for p, _k in book.walk()]
    read = getattr(book, "read_public", None) or (lambda p: book.store.get(book.resolve(p)))
    escrowed, secrets, grants = {}, {}, []
    for b, p in escrow_paths(paths).items():
        escrowed[b] = json.loads(read(p))
    for p in paths:
        if p.startswith(SECRET_FOLDER + "/") and p.endswith(".yobj"):
            y = json.loads(read(p))
            secrets[y.get("secret_name") or p.rsplit("/", 1)[-1][:-5]] = y
        elif p.startswith(SELF_GRANT_FOLDER + "/") and p.endswith(".yobj"):
            grants.append(json.loads(read(p)))
    return escrowed, secrets, grants


def open_keyring(book: Any, *, home_book_uuid: str, genesis: str = "", home_key: Optional[bytes] = None,
                 recovery_private: Optional[bytes] = None,
                 recovery_public: Optional[bytes] = None) -> dict:
    """Open the whole escrowed keyring from a loaded home book. Give EITHER `home_key` (the off-system backup
    path) OR the words-derived `recovery_private` + `recovery_public` (the recovery-words path). A v2 home grant
    opens with the 96-byte PQ-seed bundle (`recovery_keypair_from_pq_seed`), a v1 one with the 32-byte X25519
    private key; the grant's recorded scheme decides which. Returns, in memory:

        {"home_key": bytes, "keys": {book_uuid: key, …(incl. the home book)}, "secrets": {name: bytes},
         "failed": {book_uuid_or_name: reason}}

    An entry that does not open lands in `failed` (never raised mid-walk: one bad leaf must not hide the
    rest). The caller owns the returned keys; this function prints and logs nothing."""
    escrowed, secrets, grants = read_escrow(book)
    if home_key is None:
        if recovery_private is None or recovery_public is None:
            raise ValueError("open_keyring needs home_key, or recovery_private + recovery_public")
        merged = keygrants.merge_grants(grants, home_book_uuid)
        if merged is None:
            raise EscrowError(f"no grant of the home key ({home_book_uuid}) is filed under {SELF_GRANT_FOLDER}")
        home_key = open_home_key(merged, recovery_private, recovery_public)
    keys, opened_secrets, failed = {home_book_uuid: bytes(home_key)}, {}, {}
    for b, y in escrowed.items():
        try:
            keys[b] = open_escrowed_key(y, home_book_uuid=home_book_uuid, home_key=home_key, book_uuid=b)
        except EscrowError as exc:
            failed[b] = str(exc)
    for name, y in secrets.items():
        try:
            opened_secrets[name] = open_escrowed_secret(y, genesis=genesis, home_key=home_key)
        except EscrowError as exc:
            failed[name] = str(exc)
    return {"home_key": bytes(home_key), "keys": keys, "secrets": opened_secrets, "failed": failed}


__all__ = [
    "CONTENT_KEY_PURPOSE", "ESCROWED_KEY_TYPE_DOC", "ESCROWED_KEY_YTYPE", "ESCROWED_SECRET_TYPE_DOC",
    "ESCROWED_SECRET_YTYPE", "ESCROW_FOLDER", "EscrowConfig", "EscrowError", "SECRET_FOLDER",
    "SELF_GRANT_FOLDER", "book_of_escrow_path", "escrow_key_yobj", "escrow_leaf_path", "escrow_paths",
    "escrow_secret_yobj", "home_grant_path", "home_grant_yobj", "open_escrowed_key", "open_escrowed_secret",
    "holds_v2_grant", "open_home_key", "open_keyring", "read_escrow", "recovery_hybrid_public_from_pq_seed",
    "recovery_keypair_from_pq_seed", "recovery_keypair_from_seed", "recovery_public_from_seed",
    "secret_leaf_path", "seed_of",
]
