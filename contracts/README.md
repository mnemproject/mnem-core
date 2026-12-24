# contracts/

Golden vectors for the contracts C1-C14 between mnem-core and the products that use it.

One file per vector: a fixed input and the exact expected bytes (or record). A test in `tests/` loads
each and fails when the output changes. A change to a vector is a contract change: see
[CONTRIBUTING.md](../CONTRIBUTING.md).

Vectors hold public test inputs only. Never put a real key, keyring, vault or seat file here.

| Vector | Contract | Test | Generator |
| --- | --- | --- | --- |
| `pq-seed-identity-v1.json` | an identity's encryption keys from its 24-word PQ seed (post-quantum design PD1): HKDF salt `mnem/pq-seed`, infos `mnem/pq-seed/enc-x25519/v1` and `mnem/pq-seed/enc-mlkem1024/v1`, the 96-byte bundle, the `enc_keys[]` entry labelled `hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1` | `tests/test_pq_seed.py` | `make_pq_seed_identity_v1.py` (refuses to overwrite without `--force`) |
| `join-request-1.2.0.json` | Packet 1 at `join_request` 1.2.0 (build plan N1b): the PQ-seed hybrid entry in `enc_keys[]`, `self_signature` over `join_claim_msg_v2` (binds the SHA-256 of the 1,600-byte key, its scheme and label), a 1.1.0 packet that still verifies [transition], and the principal's `enc_keys[]` built from the verified packet; ed25519 test signer, counting PQ seed | `tests/test_joinpackets.py` | `make_join_request_1_2_0.py` (refuses to overwrite without `--force`) |
| `mail-correspondence-seal-v2.json` | the hybrid seals of build plan N3a: `mail` 1.2.0 (`schemes` map), `email` 1.1.0 and the four correspondence lanes 1.1.0 (`scheme`), each kept sealed v2 (X25519 + ML-KEM-1024 to the PQ-seed hybrid key) and v1 in its previous shape; all open with the PQ seed's 96-byte bundle. Seals are randomised, so the records are frozen and the generator's output is compared by shape | `tests/test_n3a_mail_correspondence_seal.py` | `make_mail_correspondence_seal_v2.py` (refuses to overwrite without `--force`) |
| `design-namespaces-v1.json` | the `design_namespaces` request (contract v1): the canonical JSON, `base.seen` and `params.digest`, designs every implementation accepts, and designs it refuses with the rule each breaks. Copy it into any repository that builds, checks or shows a design | `tests/test_namespace_design.py` | `make_design_namespaces_v1.py` (refuses to overwrite without `--force`) |
