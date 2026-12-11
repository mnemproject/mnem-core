# mnem-core

The **protocol library** of mnem: everything the mnem Archivist, the Reading Room and mnem cloud must agree
on, byte for byte. Apache-2.0.

**The rule:** if two products must agree on the bytes, it is core. If only one product runs it, it lives in
that product. If a product needs another's behaviour, it calls that product's contract, never its code.

Core holds:

- **records and types**: yettagam types and record schemas (request kinds included), the record vocabulary,
  `whoami`, principal and identity records;
- **sealing and keys**: the keyring, key wrapping (v2 with ML-KEM-1024), key delivery and grants,
  post-quantum identity binding, 24-word seeds;
- **the book**: the book tree, cascade and navigation, commits and merges, sharding, `kilai` (the local book
  worktree) and the stack wiring that opens a book;
- **transport**: the mnembook client and relay transport, push negotiation, kuri / IPFS CID;
- **distribution**: the `release` record and its verifier, code releases;
- **contracts**: versioned contracts and their golden vectors (`contracts/`).

Core never holds a service, a UI, a deploy or a governance decision.

## Status

`0.x`: the API is not yet stable. Every MINOR version may change a contract; each one is listed in
[CHANGELOG.md](CHANGELOG.md). Python 3.11 or newer.

## Install

mnem-core is not on PyPI yet. Each release is published as a wheel with its sha256; install it by hash:

```bash
pip install --no-deps --require-hashes -r mnem-core.txt   # mnem-core==X.Y.Z --hash=sha256:<hex>
pip install "blake3>=0.4" "cryptography>=50" "certifi>=2024"
```

Optional extras: `schema` (jsonschema), `media` (Pillow, pillow-heif), `chain` (substrate-interface),
`gcs` (Google Cloud Storage), `http` (urllib3).

Wheels are reproducible: `scripts/build_wheel.sh` at a release tag rebuilds the published file bit for bit
(the build tools are pinned there), so anyone can check a published sha256.

## Layout

```
src/mnem_core/        the package (mnembook.* under mnem_core/mnembook/, the schemas under mnem_core/schemas/)
tests/                the suite; golden vectors in tests/golden/ and tests/vectors/
contracts/            golden vectors for the contracts
scripts/              build_wheel.sh (reproducible local build) and the layer-move tools
docs/                 how modules moved in, how wheels are published
```

## Develop

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test,build]'
make test
make build     # reproducible wheel into dist/; never uploaded
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: see [SECURITY.md](SECURITY.md).
