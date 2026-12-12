# Changelog

mnem-core follows MAJOR.MINOR.PATCH. While MAJOR is 0, any MINOR may change a contract; the contract's
`$version` and its golden vector change with it (CONTRIBUTING.md).

Modules moved in from the mnem Archivist layer by layer, with their history kept, so every version
below 0.17.0 is a step of that move rather than a separate feature release.

## 0.20.1 — 2026-12-12

- Fix a 0.20.0 regression: the vault-wide key scans that 0.20.0 added (in `init_identity` and
  `init_agent_identity`) aborted the WHOLE record on a folder with an unsafe NAME. For example,
  `deployments/a..b/` raised `UnsafeName` from `list_identities`, so a person re-using their operator key on a
  second archive was refused (0.18.0 recorded it). A corrupt `identity.json` did NOT abort them: 0.20.0 already
  skipped it through `read_identity_safe`.
- The scans now skip an unsafely named deployment or identity folder (it can never be bound, so it holds no seat)
  and, as before, a corrupt `identity.json`. A genuine refusal still fires for every readable record, and its
  text names the folders the check skipped.
- An OS error reading a record (a mode-000 or root-owned `identity.json`) is NOT skipped. It propagates and the
  record is refused, as in 0.20.0. That folder binds again once the fault clears, so these checks fail closed.

## 0.20.0 — 2026-12-11

- `operator_vault`: a DISPOSABLE AGENT identity kind. A scheduled task or cloud session is an agent with its own
  wallet; its seed is generated, written there and never backed up (losing it is fine). `init_agent_identity(…,
  set_by=…, reason=None)` records it: `identity.json` carries `kind: "agent"`, `disposable: true` and
  `disposable_decision: {set_by, set_at, reason?}`. New: `AGENT`, `is_disposable_agent`, `acts_as`, `kind_label`.
- The backup gate: `require_backed_up` (and so `ops/join-request.py`'s release path) lets a disposable agent
  through with no ack and returns `{disposable, kind, decision}` in place of one. The exemption comes only from
  the identity record (all three fields, written at creation); there is no CLI flag or environment variable for
  it. Every other identity is gated as before, with the refusal message unchanged byte for byte.
- No flip: the kind is fixed at creation. `init_agent_identity` refuses an existing dir unless it is already a
  disposable agent (a missing, blank or unreadable `identity.json` included), and refuses a key that any identity
  in the vault holds as another kind, on any deployment and under any ss58 prefix. `init_identity` never takes
  `kind="agent"`, and `write_identity` never creates an agent record and refuses to add, drop or change the agent
  kind, `disposable` or the decision. The reverse holds too: no new seat of another kind is recorded for a
  key a disposable agent holds (any deployment, any prefix). `set_by` and `reason` are one printable line; `now` must be ISO-8601.
- `read_identity`: an `identity.json` that parses but is not a JSON object is `CorruptArtifact`.
- An agent does an operator's acts: `choose(kind="operator")`, `list_identities(kind="operator")` and
  `vault_cli.bind`/`env_from_context` accept it (so two seats, an operator and an agent, are still ambiguous,
  never a guess).
- `list_identities(…, with_kind=True)` returns `(name, kind_label)` pairs; VAULT.md shows a `kind:` line per
  identity and says a disposable agent's keys are never backed up, by whose decision and when.

## 0.19.0 — 2026-12-11

- `code_release`: one version scheme, `M.N.P` (auto-update build plan, P5). `parse_version` accepts it and returns
  the same sort key as `release_book.version_key`: `M.N.P` → `(2, M, N, P, 0)`, the earlier `YYYY.MM.DD-<n>` →
  `(1, Y, M, D, n)`, so every dated version (still accepted) is older than every `M.N.P`. **The key's shape
  changed** (it was `(date, n)`): a caller that unpacked it uses `version_date()` instead (`code_push` does).
- `next_version(day, existing, scheme="semver")` gives MINOR + 1 over the highest `M.N.P`; the dated scheme is
  refused once any `M.N.P` exists (a dated version would never be the latest). New: `is_semver`, `version_date`.
- `code_push.version_json_for`: an `M.N.P` version names no date, so `released_at` must be passed.
- The Reading Room updater's `parse_version` already orders versions this way; nothing to mirror there.

## 0.18.0 — 2026-12-11

- `release_book.file_build_many`: one release record holding several artifacts (a build's download zip AND its
  updater payload), pinned by the kuri of `snapshot_manifest` and attested by one push. `file_build` is now
  `file_build_many` with one file, byte for byte. (Auto-update build plan, P1.)

## 0.17.1 — 2026-12-11

- The first public release's code, re-versioned so every consumer pins the wheel published on GitHub.
  No change in behaviour from 0.17.0.
- Note on 0.17.0: two different 0.17.0 wheels exist. The mnem Archivist pinned one built before the
  public-release preparation (sha256 `b2fa3d78…`); the public release carries another (`be8633ed…`). They
  differ only in docstrings, the README and tests. Pin 0.17.1 instead of either.

## 0.17.0 — 2026-12-11

- Actants PR C: requests (the request record and its kinds for actants).
- First public release preparation: README, SECURITY.md, this changelog, a test-only CI workflow
  (suite on Python 3.11 and 3.13, plus a reproducible-wheel check), and a test that refuses personal
  and tenant names in the tracked tree.

## 0.16.0 — 2026-12-10

- Actants PR B, on top of 0.15.0.

## 0.15.0 — 2026-12-10

- B11 wave d: the six operator flows (`mnem_core.ops`) import core; kilai's edges to code that stays in
  the products are injected.

## 0.13.0 — 2026-12-10

- B11 wave c: `bootstrap_plan`, `kilai_window` and `kilai_stacks` moved in; the Stack surface is injected.

## 0.12.0 — 2026-12-09

- Re-versioned after parallel landings (0.9.0, 0.11.0).

## 0.11.0 — 2026-12-10

- B11 wave b: `domain_vocab` and `request_record`, cut down to the half both products share.

## 0.9.0 — 2026-12-09

- Layer 9 (B11 wave a): `acting`, `permalink`, `seed_words`, `serving`, `treebook`.

## 0.2.0 – 0.8.0 — 2026-12-08 to 2026-12-09

- Layers 2–8 moved in with their tests: keyring and key wrapping, the book tree and cascade, kilai,
  the mnembook client and transport, schemas and record vocabulary.

## 0.1.0 — 2026-12-08

- Wave 1 modules. First wheel, built reproducibly (`scripts/build_wheel.sh`).
