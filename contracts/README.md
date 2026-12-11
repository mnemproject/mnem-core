# contracts/

Golden vectors for the contracts C1-C14 between mnem-core and the products that use it.

One file per vector: a fixed input and the exact expected bytes (or record). A test in `tests/` loads
each and fails when the output changes. A change to a vector is a contract change: see
[CONTRIBUTING.md](../CONTRIBUTING.md). Empty until B10 (the module moves) adds the first ones.

Vectors hold public test inputs only. Never put a real key, keyring, vault or seat file here.
