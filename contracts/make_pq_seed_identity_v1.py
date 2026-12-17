"""Write `pq-seed-identity-v1.json`, the frozen vectors of the PQ-seed encryption keys (design PD1, build plan N1).

Every seed here is PUBLIC test material: a counting seed, a repeated-byte seed and the all-zero-entropy 24-word
BIP-39 phrase ("abandon" x23 + "art"). Never put a real identity's words, seed or key here.

The file is FROZEN: the derivation strings and the label are fixed for good once a PQ-seed key is published, and
`tests/test_pq_seed.py` fails when any output changes. The script refuses to overwrite the file unless `--force`;
regenerating it is a contract change (CONTRIBUTING.md): bump `version` and the label/infos together.

    .venv/bin/python contracts/make_pq_seed_identity_v1.py [--force]
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from mnem_core import keywrap, pq_seed  # noqa: E402

OUT = HERE / "pq-seed-identity-v1.json"
SEEDS = (
    ("counting-seed", None, bytes(range(32))),
    ("repeated-a5-seed", None, b"\xa5" * 32),
    ("bip39-zero-entropy-24", " ".join(["abandon"] * 23 + ["art"]), None),
)
#: A fixed, public "account" public key the entry is built against (not any seed above): 32 bytes of 0x11.
ACCOUNT_PUBLIC = b"\x11" * 32


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def entry(name: str, phrase: str | None, seed: bytes | None) -> dict:
    seed = pq_seed.pq_mini_secret(phrase if phrase else seed)
    ident = pq_seed.derive_pq_identity(seed)
    _, own_v2_pub = keywrap.derive_recipient_keypair_v2(seed)     # the SAME seed under the old identity strings
    out: dict = {"name": name}
    if phrase:
        out["phrase"] = phrase
    out.update({
        "mini_secret_hex": seed.hex(),
        "sr25519_public_hex": pq_seed._sr25519_public(seed).hex(),
        "x25519_pub_hex": ident.x25519_public.hex(),
        "mlkem1024_pub_sha256": _sha256(ident.mlkem_public),
        "private_bundle_sha256": _sha256(pq_seed.bundle_from_pq_seed(seed)),
        "public_bundle_sha256": _sha256(ident.public_bundle),
        "not_own_seed_x25519_pub_hex": own_v2_pub[:keywrap.KEY_LEN].hex(),
        "not_own_seed_mlkem1024_pub_sha256": _sha256(own_v2_pub[keywrap.KEY_LEN:]),
        "entry": pq_seed.pq_seed_enc_key_entry(seed, account_public=ACCOUNT_PUBLIC,
                                               enc_key_hex=ident.x25519_public.hex()),
    })
    return out


def build() -> dict:
    return {
        "format": "mnem-core/pq-seed-identity",
        "version": 1,
        "about": ("An identity's encryption keys from its separate 24-word PQ seed (design PD1). Input: the PQ "
                  "seed's 32-byte sr25519 mini secret (substrate-bip39 of the words, as pq-identity-v1.json "
                  "describes). Each key = HKDF-SHA256(ikm=mini_secret, salt, info, length) fed to the scheme's "
                  "keygen; salt and info are ASCII bytes. The private bundle is X25519 private (32) || ML-KEM-1024 "
                  "seed (64); the public bundle X25519 public (32) || ML-KEM-1024 public (1568). not_own_seed_* are "
                  "the same seed under the OLD identity strings, which must differ. All seeds are public test "
                  "material."),
        "derivations": {
            "x25519": {"salt": pq_seed.PQ_SEED_SALT.decode(), "info": pq_seed.PQ_SEED_INFO_X25519.decode(),
                       "length": 32},
            "mlkem1024": {"salt": pq_seed.PQ_SEED_SALT.decode(), "info": pq_seed.PQ_SEED_INFO_MLKEM.decode(),
                          "length": 64, "keygen": "FIPS 203 seed d||z"},
        },
        "entry_label": pq_seed.ENC_DERIVATION_PQ_SEED,
        "entry_scheme": keywrap.ENC_KEY_SCHEME_HYBRID,
        "account_public_hex": ACCOUNT_PUBLIC.hex(),
        "vectors": [entry(*s) for s in SEEDS],
    }


if __name__ == "__main__":
    if OUT.exists() and "--force" not in sys.argv:
        sys.exit(f"{OUT.name} exists and is frozen; pass --force to regenerate it")
    OUT.write_text(json.dumps(build(), indent=2) + "\n")
    print(f"wrote {OUT}")
