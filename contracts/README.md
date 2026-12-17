# contracts/

Golden vectors for the contracts C1-C14 between mnem-core and the products that use it.

One file per vector: a fixed input and the exact expected bytes (or record). A test in `tests/` loads
each and fails when the output changes. A change to a vector is a contract change: see
[CONTRIBUTING.md](../CONTRIBUTING.md).

Vectors hold public test inputs only. Never put a real key, keyring, vault or seat file here.

| Vector | Contract | Test | Generator |
| --- | --- | --- | --- |
| `pq-seed-identity-v1.json` | an identity's encryption keys from its 24-word PQ seed (post-quantum design PD1): HKDF salt `mnem/pq-seed`, infos `mnem/pq-seed/enc-x25519/v1` and `mnem/pq-seed/enc-mlkem1024/v1`, the 96-byte bundle, the `enc_keys[]` entry labelled `hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1` | `tests/test_pq_seed.py` | `make_pq_seed_identity_v1.py` (refuses to overwrite without `--force`) |
