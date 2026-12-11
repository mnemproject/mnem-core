"""Write `pq-identity-v1.json`, the shared post-quantum identity vectors (plan F1).

ONE file both sides read: the Python tests now (`tests/test_pqkeys.py`) and the runtime later
(pallet-pq-keys, RustCrypto ml-dsa). Every seed here is PUBLIC test material: a counting seed, the public
substrate dev phrase and the all-zero-entropy 24-word BIP-39 phrase. Never put a real identity's words here.

The keys are deterministic and pinned exactly. ML-DSA signing in pyca is hedged (randomized), so the
signatures are a frozen sample to VERIFY, not to reproduce. `must_fail` lists, per key, inputs a verifier
must REJECT (a verifier that always says yes passes nothing). Rerunning rewrites the signatures and nothing
else: every key stays byte-identical. It refuses to overwrite the file unless `--force`, because the file is
frozen once the runtime reads it.

    cd services/content && python tests/vectors/make_pq_identity_v1.py [--force]
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from mnem_core import keywrap, pqkeys  # noqa: E402

OUT = HERE / "pq-identity-v1.json"
MESSAGE = b"mnem/pq-identity-v1 test message"
CONTEXTS = (b"mnem/vectors", bytes([0xA5]) * 255)   # a plain one, and the 255-byte maximum
SEEDS = (
    ("counting-seed", None, bytes(range(32))),
    ("substrate-dev-phrase-12", "bottom drive obey lake curtain smoke basket hold race lonely fit walk", None),
    ("bip39-zero-entropy-24", " ".join(["abandon"] * 23 + ["art"]), None),
)


def mini_secret(phrase: str) -> bytes:
    from substrateinterface import Keypair
    s = Keypair.create_from_mnemonic(phrase).seed_hex
    return bytes.fromhex(s.removeprefix("0x")) if isinstance(s, str) else bytes(s)


def entry(name: str, phrase: str | None, seed: bytes | None) -> dict:
    seed = seed if seed is not None else mini_secret(phrase)
    x_priv, x_pub = keywrap.derive_recipient_keypair(seed)
    _, v2_pub = keywrap.derive_recipient_keypair_v2(seed)
    d_priv, d_pub = pqkeys.derive_signing_keypair(seed)
    sigs = [{"context_hex": ctx.hex(), "signature_hex": pqkeys.sign(d_priv, MESSAGE, context=ctx).hex()}
            for ctx in CONTEXTS]
    out = {"name": name}
    if phrase:
        out["phrase"] = phrase
    out.update({
        "mini_secret_hex": seed.hex(),
        "x25519_pub_hex": x_pub.hex(),
        "mlkem1024_pub_sha256": hashlib.sha256(v2_pub[keywrap.KEY_LEN:]).hexdigest(),
        "mldsa87_seed_hex": d_priv.hex(),
        "mldsa87_pub_sha256": hashlib.sha256(d_pub).hexdigest(),
        "mldsa87_pub_hex": d_pub.hex(),
        "mldsa87_signatures": sigs,
        "must_fail": must_fail(sigs[0]),
    })
    return out


def must_fail(good: dict) -> list[dict]:
    sig, ctx = bytes.fromhex(good["signature_hex"]), bytes.fromhex(good["context_hex"])
    flipped = bytes([sig[0] ^ 1]) + sig[1:]
    hint_pad = sig[:-1] + bytes([sig[-1] ^ 1])      # last byte: the hint encoding's index padding
    cases = (
        ("wrong context", MESSAGE, b"mnem/vectorz", sig),
        ("empty context", MESSAGE, b"", sig),
        ("context over 255 bytes", MESSAGE, ctx + bytes(256 - len(ctx)), sig),
        ("message plus one byte", MESSAGE + b"\x00", ctx, sig),
        ("first signature bit flipped", MESSAGE, ctx, flipped),
        ("hint padding altered", MESSAGE, ctx, hint_pad),
        ("signature truncated by one byte", MESSAGE, ctx, sig[:-1]),
        ("signature with one trailing byte", MESSAGE, ctx, sig + b"\x00"),
    )
    return [{"reason": r, "message_hex": m.hex(), "context_hex": c.hex(), "signature_hex": g.hex(),
             "expect": "reject"} for r, m, c, g in cases]


def build() -> dict:
    return {
        "name": "mnem pq-identity vectors",
        "version": 1,
        "about": ("Identity keys derived from an sr25519 mini secret (BIP-39 words -> substrate mini secret). "
                  "Each key = HKDF-SHA256(ikm=mini_secret, salt, info, length) fed to the scheme's keygen. "
                  "Salt and info are ASCII bytes. ML-DSA signatures are hedged: verify them, do not expect to reproduce "
                  "them; every must_fail case must be rejected (a verify that returns false, not an error)."),
        "derivations": {
            "mini_secret": {
                "scheme": "substrate-bip39 mini_secret_from_entropy (what sr25519 / Keypair.create_from_mnemonic use)",
                "recipe": ("PBKDF2-HMAC-SHA512(password = BIP-39 ENTROPY bytes (not the phrase text), "
                           "salt = ASCII 'mnemonic' + passphrase, 2048 iterations)[:32]; passphrase empty, "
                           "no derivation path. NOT the standard BIP-39 seed, which PBKDF2s the phrase text."),
            },
            "x25519": {"label": keywrap.ENC_DERIVATION, "salt": "mnem/identity",
                       "info": "mnem/enc-x25519/v1", "length": 32},
            "mlkem1024": {"label": keywrap.ENC_DERIVATION_MLKEM, "salt": "mnem/identity",
                          "info": "mnem/enc-mlkem1024/v1", "length": 64, "keygen": "FIPS 203 seed d||z"},
            "mldsa87": {"label": pqkeys.SIG_DERIVATION_MLDSA, "salt": "mnem/identity",
                        "info": "mnem/sig-mldsa87/v1", "length": 32, "keygen": "FIPS 204 KeyGen_internal(xi)",
                        "signing": "pure ML-DSA-87, FIPS 204 context string, hedged"},
        },
        "message_hex": MESSAGE.hex(),
        "vectors": [entry(*s) for s in SEEDS],
    }


if __name__ == "__main__":
    if OUT.exists() and "--force" not in sys.argv:
        sys.exit(f"{OUT.name} exists and is frozen; pass --force to regenerate it")
    OUT.write_text(json.dumps(build(), indent=2) + "\n")
    print(f"wrote {OUT}")
