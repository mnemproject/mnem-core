"""Write `join-request-1.2.0.json`, the frozen vectors of the join_request 1.2.0 Packet 1 (post-quantum build plan N1b).

A 1.2.0 Packet 1 carries the joiner's PQ-seed hybrid key (`enc_keys[]`, one entry) and its `self_signature` covers
`join_claim_msg_v2`, which binds the SHA-256 of that 1,600-byte key, its scheme and its label, so a relay that swaps the
unsigned ML-KEM half breaks the signature. The file also keeps a 1.1.0 packet, which still verifies [transition].

Every key here is PUBLIC test material: the signer is ed25519 from 32 bytes of 0x42 (deterministic signatures; the
production scheme is sr25519, and `verify` is scheme-agnostic), and the PQ seed is the counting seed of
`pq-seed-identity-v1.json`. Never put a real identity's words, seed or key here.

The file is FROZEN: `tests/test_joinpackets.py` regenerates it and fails when any output changes. The script refuses to
overwrite the file unless `--force`; regenerating it is a contract change (CONTRIBUTING.md): bump join_request's
`$version` with it.

    .venv/bin/python contracts/make_join_request_1_2_0.py [--force]
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

import json  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from mnem_core import joinpackets, pq_seed  # noqa: E402

OUT = HERE / "join-request-1.2.0.json"
SIGNER_SEED = b"\x42" * 32           # public test material: the ed25519 signer
PQ_SEED = bytes(range(32))           # public test material: the counting seed of pq-seed-identity-v1.json
DEPLOYMENT = "vector-archive"
CREATED_AT = "2026-12-17T00:00:00Z"
PROFILE = {"full_name": "Vector Joiner"}


def build() -> dict:
    sk = Ed25519PrivateKey.from_private_bytes(SIGNER_SEED)
    address = sk.public_key().public_bytes_raw().hex()
    sign = lambda m: sk.sign(m).hex()                                          # noqa: E731
    ident = pq_seed.derive_pq_identity(PQ_SEED)
    enc_key = ident.x25519_public.hex()
    entry = pq_seed.pq_seed_enc_key_entry(PQ_SEED, account_public=sk.public_key().public_bytes_raw(),
                                          enc_key_hex=enc_key)
    v2 = joinpackets.sign_join_request(
        joinpackets.build_join_request(DEPLOYMENT, address, enc_key, created_at=CREATED_AT, profile=PROFILE,
                                       enc_keys=[entry]), sign)
    v1 = joinpackets.sign_join_request(
        joinpackets.build_join_request(DEPLOYMENT, address, enc_key, created_at=CREATED_AT, profile=PROFILE), sign)
    key_sha = joinpackets.hybrid_key_sha256(entry["key"])
    claim_v2 = joinpackets.join_claim_msg_v2(DEPLOYMENT, address, enc_key, CREATED_AT, scheme=entry["scheme"],
                                             derivation=entry["derivation"], hybrid_key_sha256=key_sha)
    claim_v1 = joinpackets.join_claim_msg(DEPLOYMENT, address, enc_key, CREATED_AT)

    def _verify(addr, msg, sig):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
            return True
        except Exception:  # noqa: BLE001
            return False

    principal = joinpackets.principal_from_join_request(v2, verify=_verify)
    return {
        "format": "mnem-core/join-request",
        "ytype": "join_request",
        "ytype_version": joinpackets.JOIN_REQUEST_LOCAL_TYPE["$version"],
        "about": ("Packet 1 at join_request 1.2.0: enc_keys[] holds the joiner's ONE PQ-seed hybrid entry, and "
                  "self_signature is over join_claim_msg_v2 = utf-8 'mnem-join/v2:{deployment}:{address}:{enc_key}:"
                  "{created_at}:{scheme}:{derivation}:{sha256(hybrid key bytes) hex}'. A 1.1.0 packet (no enc_keys) "
                  "signs join_claim_msg = 'mnem-join:{deployment}:{address}:{enc_key}:{created_at}' and still "
                  "verifies [transition]. Signer: ed25519 (test; sr25519 in production). All keys are public test "
                  "material."),
        "signer_seed_hex": SIGNER_SEED.hex(),
        "pq_seed_mini_secret_hex": PQ_SEED.hex(),
        "hybrid_key_sha256": key_sha,
        "claim_v2_utf8": claim_v2.decode("utf-8"),
        "claim_v1_utf8": claim_v1.decode("utf-8"),
        "packet_1_2_0": v2,
        "packet_1_1_0": v1,
        "principal_enc_key": principal["enc_key"],
        "principal_enc_keys": principal["enc_keys"],
    }


if __name__ == "__main__":
    if OUT.exists() and "--force" not in sys.argv:
        sys.exit(f"{OUT.name} exists and is frozen; pass --force to regenerate it")
    OUT.write_text(json.dumps(build(), indent=2) + "\n")
    print(f"wrote {OUT}")
