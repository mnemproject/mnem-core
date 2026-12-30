# Changelog

mnem-core follows MAJOR.MINOR.PATCH. While MAJOR is 0, any MINOR may change a contract; the contract's
`$version` and its golden vector change with it (CONTRIBUTING.md).

Modules moved in from the mnem Archivist layer by layer, with their history kept, so every version
below 0.17.0 is a step of that move rather than a separate feature release.

## 0.27.0 — 2026-12-30

- `request` 1.26.0: ONE closed-vocabulary change. `kind` gained `invite_address`: someone in an archive asks for one
  address (a new person's, one already in the archive, or their own) to be let into namespaces. `target` is the
  address; params are exactly `{address, namespaces: [{path, seat: actant|listener}], expires_at, nonce[, reason]}`,
  one to 32 namespaces. The address has one accepted spelling (prefix 42, checksum checked).
  `reason` is at most 500 characters and not blank. It may hold newlines, but no other control or line-separator
  character, and no bidirectional embedding, override or isolate (as a design's `note`). No property change. The
  golden digest of `REQUEST_LOCAL_TYPE` and the kind count (53) change with it. This library only validates the
  shape. As for `design_namespaces`, the PR that moves the archivist's pin MUST add the kind to
  `NON_DELEGABLE_KINDS` in `physical/policy.py`, with a not-in-`x:enum` test, or a standing rule could approve one.
- `ops.register_join` and `ops.read_correspondence` sign the listings they ask an index for, with the headers
  `reqauth.list_request_headers` makes. An index run with `INDEX_REQUIRE_LIST_AUTH=1` answers only a signed reader:
  before this a joiner was told their `/whoami.yobj` was "not projected yet", and a reply was reported as not there.
  Both now say when the index refused. `read_correspondence._list_folder` takes an optional `sign`, and raises
  `ListingRefused` on a 401 or 403 where it returned an empty list.
- `ops.register_join` finishes, and records the deployment, when only the read back of `/whoami.yobj` fails: it says so
  and exits 0. Before, a `/whoami.yobj` the index did not list stopped it with an error after the chain step had been made.
- `ops.read_correspondence` opens answers sealed to a born-native identity: its key comes from its PQ words (the vault
  seat's, or the `pq-words.json` beside a `--keyfile` named `join-keys.json`), and it refuses plainly when they are
  missing. Before, every answer sealed to it with the post-quantum scheme was reported as one it "could not open".

## 0.26.0 — 2026-12-24

- `request` 1.25.0: ONE closed-vocabulary change. `kind` gained `design_namespaces` (contract v1 with its
  clarifications, 2026-12-22): a person designs a whole namespace tree and sends one request; the custodian approves
  that exact design once; the toolbox builds it one chain write at a time. `target` is the base namespace path;
  params are exactly `{design, base, ops, digest}`. No property change. The golden digest of `REQUEST_LOCAL_TYPE`
  and the kind count (52) change with it.
  This library only validates the shape. The archivist's delegability is a DENY-list (`NON_DELEGABLE_KINDS` in
  `physical/policy.py`, with `REQUEST_KINDS` imported from here), so a pin move WITHOUT adding `design_namespaces` to
  that tuple would make the kind delegable: the archivist MUST add it, with a not-in-`x:enum` test, in the PR that
  moves the pin.
- New module `namespace_design` (pure, no I/O): `canonical_json`, `design_digest` (`params.digest`), `tree_digest`
  (`base.seen`) and `validate_design`. A book's name follows the archivist's existing rule
  (`[a-z0-9][a-z0-9._-]{0,63}`, never all digits). A seat address is checked in full (checksum, prefix 42) without
  the optional `scalecodec`, so one account has one accepted spelling. What the custodian is shown (`title`,
  `display`, `note`) holds no control, line-separator or bidirectional-override character (a note may hold
  newlines), and a title or display has at least one visible character; a channel is at most 2^53-1; a design never
  makes its own base. Who may ask, and whether a named channel exists, sits under the base or is empty, are the
  fulfilment's checks.
- `move_namespace` in a design takes an optional `with_contents: true` (never `false`: leaving it out is the one way to
  say no). Without it a namespace moves only while it is empty; with it, what it holds goes too. Added before the
  first release of the design contract, so its version stays 1. A toolbox that cannot move contents yet still refuses a
  namespace that is not empty, with or without the field.
- Frozen vectors `contracts/design-namespaces-v1.json` and their generator, for the other repositories to copy.
- A kilai commit can carry links. New optional keyword `graph` (a list of base-type `graph[]` edges) on
  `kilai_types.build_vcs_commit`, `GitBook.commit` and `KilaiLocal.commit`, and a repeatable
  `--link PREDICATE TARGET` on the kilai CLI's `commit`. New helpers `kilai_types.commit_link` (builds one edge)
  and `check_commit_graph` (the gate). A malformed edge or a predicate outside the closed vocabulary is refused
  before anything is written.
  - NOT a contract change: `graph` is already the base type's field, so `vcs_commit` stays 1.0.0 and a commit
    without links keeps its exact bytes and address (pinned in `tests/test_kilai_commit_links.py`).
  - Commit records are stored UNENCRYPTED, so a link's predicate, target and label are readable without the book
    key, as the message and author already are.
  - Links stay on the commit they were given to (a merge commit has none), and nothing fetches what they point at.
    The CLI refuses `--link` on a `--shallow` worktree, which makes no commit record.

- `CloudChain.ensure_funded` raises `ChainError` and sends nothing when the balance cannot be read. It took a failed
  read for an empty account and paid the whole amount again.

## 0.25.0 — 2026-12-18

- CONTRACT CHANGE, mail and correspondence seal to the recipient's hybrid key (post-quantum build plan N3a, design
  PD1). Every sealer in `mail`, `envelope` and `correspondence` now takes the recipient's RECORD (its verified
  principal: `enc_key` and `enc_keys[]`) and chooses the scheme by the N1b rule, through the new
  `keydelivery.seal_to_recipient(enc_key, record, *, seal_v1, seal_v2, hybrid=True, what)`: v2 (X25519 + ML-KEM-1024,
  keywrap v2) to the single qualifying PQ-seed key; v2 to an old own-seed key [transition]; v1 only when the
  recipient publishes no qualifying hybrid key. A recipient carrying ANY PQ-seed entry is NEVER sealed v1: no single
  qualifying PQ-seed key, only an old-label key beside it, `hybrid=False`, or a failing v2 seal each raise instead
  (`KeyDeliveryError`; `CorrespondenceDeliveryError` from the lanes, so callers defer as for an unverified principal).
  No sealer derives or publishes from the old own-seed label.
  - `mail.seal_mail(plaintext, recipients, *, context, hybrid=True)`: each value is the recipient's record, or its
    raw 32-byte X25519 key (the pre-N3a shape, sealed v1) [transition: the archivist callers pass records in N3b].
    One refused recipient refuses the whole message. Returns `{sealed_body, wrapped_keys[, schemes]}`; `schemes`
    (address -> `x25519+ml-kem-1024/v2`) appears only when a wrap is v2. New `mail.open_mail_record(mail, address,
    private)` opens by the recorded scheme.
  - LIMITS, said plainly. (1) A raw 32-byte key is sealed v1 EVEN TO A PQ-NATIVE RECIPIENT: core cannot see the
    recipient's entry, so the fail-closed rule applies only once the caller passes the recipient's record (the
    archivist callers move to records in N3b). (2) Every recipient of one mail shares one per-message key, so a mail
    with a v1 co-recipient is only as strong as its weakest wrap: a v2 wrap to the PQ-native recipient does not
    protect the body if another recipient's wrap is v1.
  - `mail` type `$version` 1.1.0 -> **1.2.0**: optional `schemes` map. `build_mail(..., schemes=)` refuses an address
    that is not a recipient and an unknown scheme; `mail_filer` carries `schemes` through and, for a mail carrying
    it, supersedes the mailbox's OWN older same-major `mail` type doc (never defines an absent one), filed with the
    same `file_arikuri` as the mail leaf. The filer output then gains `typedef: {path, kuri, change: "modified"}`
    (additive; absent when nothing was upgraded) so the caller attests the type leaf in the same anchor.
  - `envelope.seal_email_body(body_doc, recipient, *, context, hybrid=True)` takes the operator's record (or the
    raw key, v1) and returns `scheme` for a v2 wrap; `build_email_record(..., scheme=)`. `email` type `$version`
    1.0.0 -> **1.1.0**: optional `scheme`. `deliver_email` refuses (`EmailDeliveryError`, nothing filed) a record
    not wrapped v2 for a principal carrying a PQ-seed entry: the `scheme` label AND the `wrapped_key` blob itself
    (the v2 magic and the exact v2 length), so a v1 wrap labelled v2 is refused too. Raw 32-byte keys passed to
    `seal_email_body` are sealed v1 until the drain passes the principal (N3b), and `deliver_email` then refuses
    them for a PQ-seed principal.
  - `correspondence.deliver_response` / `deliver_relay` / `deliver_discovery` / `deliver_deployment` gain
    `hybrid=True` and seal by the rule above; `build_*_leaf` gain `recipient_hybrid_pub=` (mechanical: v2 when given,
    else v1). A v2 leaf records `scheme: "x25519+ml-kem-1024/v2"`; a v1 leaf has no `scheme`, byte-compatible with
    before. `correspondence_response`, `correspondence_relay`, `discovery_response` and `deployment_record` type
    `$version` 1.0.0 -> **1.1.0**: optional `scheme`. Their registration (`validate_*_leaf`) is now version-aware
    (`local_type_state`, as `keygrants._ensure_type`): a principal book holding a 1.0.0 copy is upgraded in place
    ("modified") instead of refusing the first v2 leaf under strict validation. `deliver_discovery` validates the
    share before sealing, so a malformed share stays a `ValueError`.
  - Readers are unchanged in API: every `open_*` already opens by the recorded scheme, so 1.0.0/1.1.0 records open
    as before, and the 96-byte bundle from the PQ seed (`recipient_keys.bundle_from_pq_seed`) opens v1 and v2 alike.
- Frozen golden vector `contracts/mail-correspondence-seal-v2.json` (`format: mnem-core/mail-correspondence-seal`,
  version 2) and its generator `contracts/make_mail_correspondence_seal_v2.py`: each record sealed v2 and v1 (its
  previous shape) to the counting PQ seed of `pq-seed-identity-v1.json`. The seals are randomised, so
  `tests/test_n3a_mail_correspondence_seal.py` checks that the frozen records keep opening to their plaintexts with
  the PQ-seed bundle, validate strictly, and that a fresh build has the same shape and schemes.

## 0.24.0 — 2026-12-18

- PQ-seed encryption keys (post-quantum design PD1, row PQ2; build plan N1). New module `pq_seed`: an identity's
  encryption identity comes from its SEPARATE 24-word PQ seed, never from the account's own words (D11/D12).
  `derive_pq_identity(pq_seed)` gives the X25519 keypair and the ML-KEM-1024 keypair from the PQ seed's sr25519 mini
  secret (or the 24 words): HKDF-SHA256, salt `mnem/pq-seed`, X25519 info `mnem/pq-seed/enc-x25519/v1` (32 bytes),
  ML-KEM-1024 info `mnem/pq-seed/enc-mlkem1024/v1` (64 bytes, the FIPS 203 seed), each key with its own info.
  `bundle_from_pq_seed(pq_seed)` (also in `recipient_keys`) is the 96-byte v2 private bundle from the PQ seed alone,
  the same layout as before, so the existing unwrap code opens grants with it. `pq_seed_enc_key_entry(pq_seed, *,
  account_public, enc_key_hex=None, added_at=None)` builds the `enc_keys[]` entry with the NEW label
  `hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1` (`ENC_DERIVATION_PQ_SEED`, the label PD1 records) and refuses, by
  sr25519 PUBLIC-KEY comparison with `account_public`, a PQ seed that is the account's own seed in any spelling.
- CONTRACT CHANGE, delivery: `keydelivery.deliverable_hybrid_key` chooses among `enc_keys[]` entries in TIERS by
  label (`keydelivery.HYBRID_DELIVERY_TIERS`, N1c): tier 1 is the PQ-seed label; tier 2, a TRANSITION fallback, is the
  old own-seed label `hkdf-sha256(sr25519-mini-secret)/mnem-enc-mlkem1024/v1`, so an identity that already published
  an own-seed entry (seeded 6-17 Dec 2026) keeps getting v2 grants instead of silently dropping to v1; with neither,
  v1. The first tier holding a qualifying entry decides; within it the X25519-half-equals-`enc_key` check and the
  exactly-one rule stay, and two distinct qualifying keys in that tier fall back to v1, NOT to a lower tier (an
  ambiguous PQ-seed tier never hands the grant to an own-seed key). Tier 2 is one line to delete when no own-seed
  entry remains published (design post-quantum.md PD1, transition table). New identities never publish an own-seed
  entry: `pq_seed_enc_key_entry` builds PQ-seed entries only. `keywrap.hybrid_enc_key_entry` and
  `ENC_DERIVATION_MLKEM` are DEPRECATED (publishing from the account's own seed is forbidden, D12) but kept, with
  `derive_recipient_keypair(_v2)` and `bundle_from_seed`, so old content stays readable with the retired key.
- `pq_seed.pq_mini_secret` (and so every PQ-seed function) refuses an all-zero 32-byte mini secret with a
  `ValueError` (an unset buffer, never a real seed). The frozen vector is unchanged: its seeds are counting bytes,
  0xA5 repeated and the zero-entropy 24-word phrase, whose mini secret is not all zero bytes.
- Frozen golden vector `contracts/pq-seed-identity-v1.json` (`format: mnem-core/pq-seed-identity`, version 1) and its
  generator `contracts/make_pq_seed_identity_v1.py`: three public test seeds -> X25519 public, ML-KEM public sha256,
  the private and public bundles' sha256, the entry. `tests/test_pq_seed.py` fails if any output changes. No yType
  `$version` moves: the entry's shape (principal 3.3.0, `enc_keys[].derivation` is a free-form string) is unchanged;
  the vector carries its own contract header instead (CONTRIBUTING: "things without a marker get one").

- Escrow home grant to the PQ seed (post-quantum build plan N1b, design PD1 and PD7 point 2, inventory row E2).
  `EscrowConfig` gains `recovery_hybrid_public` and `EscrowConfig.from_pq_seed(signer, pq_seed)` (the PQ seed's 32-byte
  mini secret or its 24 words): it keeps only the PQ seed's X25519 public key (the grant map key) and its 1600-byte
  hybrid public key. It refuses a PQ seed that is the signer's own account seed by sr25519 PUBLIC KEY (as
  `pq_seed_enc_key_entry` does) against the signer's `public_key` (bytes or hex, any case, with or without 0x), and
  by mini secret against its `seed_hex` (any spelling); a signer exposing neither a readable public key
  nor a seed is refused, never waved through (needs substrate-interface, the chain extra). Not detected, as in
  `pqbind.PqSigner.from_words`: an account derived from the same words through a `//` path. `EscrowConfig.home_grant_yobj(home, home_key, existing)`
  writes the home grant v2 (`keygrants.add_grant(..., hybrid_public=...)`); the module function `home_grant_yobj`
  takes the same as `hybrid_public=`. New: `recovery_keypair_from_pq_seed` (the 96-byte bundle and the X25519 public,
  recovery side only), `recovery_hybrid_public_from_pq_seed`, `holds_v2_grant`. `open_home_key` and `open_keyring`
  open a v2 home grant with the PQ-seed bundle and a v1 one as before, by the grant's recorded scheme.
- `home_grant_yobj` REFUSES (`EscrowError`, no key material in the message) to add a v1 grant to a home-grant leaf that
  already holds a v2 one (its `schemes` records v2, or a wrapped key carries the v2 magic): a call site still on
  `EscrowConfig.from_signer` would otherwise add a second, v1 home grant under another map key, and that one grant
  opens every escrowed book key. A v1 add to a v1-only leaf, and a v2 add to any leaf, are unchanged. A rewrite keeps
  the leaf's `schemes` map, so earlier v2 grants still read as v2. No `$version` moves: the leaf is a `keygrants`
  1.2.0 leaf whose optional `schemes` map already exists.
- CONTRACT CHANGE, delivery fails closed (design PD1, build plan N1b): `deliver_key` never seals v1 to a requester
  whose principal carries ANY PQ-seed-labelled `enc_keys[]` entry (`keydelivery.carries_pq_seed_entry`, qualifying or
  not). It raises `KeyDeliveryError` (defer) and writes nothing when `hybrid=False` (so the archivist's
  `MNEM_KEY_DELIVERY_HYBRID=0` keeps its meaning only for requesters without one), when no single PQ-seed key
  qualifies (none, two distinct, or only an old-label key beside the PQ-seed entry), and when the v2 seal raises
  (an invalid ML-KEM key, a build without ML-KEM). Requesters without a PQ-seed entry keep the N1c tiers: v2 to an
  old-label key [transition], else v1, and v1 when that v2 seal raises. Tests that pinned the earlier silent v1 for
  PQ-labelled requesters now pin the refusal.
- Packet-2 keyring entry by the joiner's entry (inventory row E6): `keygrants.seal_keyring_entry` is the mechanical
  builder of the `{bookUUID, channel, book_label, sealed_key_b64, sha256[, scheme]}` entry `unwrap_keyring_entry`
  opens (v2 with `hybrid_public`, else v1 with no `scheme`, as before), and `keydelivery.join_keyring_entry(book,
  channel, key, recipient)` picks the scheme from the joiner's verified Packet-1 `enc_key` / `enc_keys[]` under the
  same tier and fail-closed rules: v2 to a PQ-seed joiner (refused, never v1, when that cannot be produced), v2 to an
  old-label-only joiner [transition], v1 to a joiner with neither. The entry's shape is unchanged (`scheme` was
  already emitted by the archivist's sealer), so no `$version` moves.
- Tests (`tests/test_n1b_escrow_sealers.py`) also pin two N1c review gaps: a PQ-labelled entry with the right X25519 half
  but a 1599-byte key does not qualify and leaves the old tier in play, and an upper-case `enc_key` still finds its
  hybrid key.

<!-- N1b, join packets (build plan N1b, the join-packet half) -->
- CONTRACT CHANGE, `join_request` `$version` 1.1.0 -> 1.2.0 (Packet 1, post-quantum build plan N1b): a born-native
  joiner's packet carries `enc_keys` (exactly ONE PQ-seed hybrid entry, `pq_seed.pq_seed_enc_key_entry`, whose X25519
  half is `enc_key`), and its `self_signature` is over the new `joinpackets.join_claim_msg_v2` = `mnem-join/v2:
  {deployment}:{address}:{enc_key}:{created_at}:{scheme}:{derivation}:{sha256 of the 1,600-byte key}`. The 1.1.0
  claim signed only the 32-byte `enc_key`, so a relay could swap the ML-KEM half; now that swap (or stripping or adding
  the entry) breaks the signature. New `joinpackets.check_join_request` returns the verified entry or raises
  `JoinPacketError` with a plain reason (no key or signature in the message); `verify_join_request` is its boolean.
  A packet carrying `enc_keys` is held to 1.2.0 (malformed entry, wrong label, wrong length or an X25519 half other
  than `enc_key` refuse). A 1.1.0 packet (no `enc_keys`) verifies exactly as before, marked `[transition: ...]` in
  `join_claim_msg`. `principal_from_join_request` gives a 1.2.0 packet's principal `enc_keys[]`: the entry rebuilt from
  the VERIFIED values with `added_at` = the signed `created_at`. Frozen vector `contracts/join-request-1.2.0.json`
  (generator `contracts/make_join_request_1_2_0.py`, refuses to overwrite without `--force`).
- `ops.join_request` mints born PQ-native: a SEPARATE 24-word PQ seed beside the account words; `enc_key` and the
  hybrid entry come from it (no longer from the account seed). The PQ words are never printed or logged and are not
  returned: they go to a key-custody copy (`…-pq-words.json`) and the operator vault (`keys/pq-words.json`, 0600, via
  `operator_vault.write_pq_words`), or `<dep>/pq-words.json` for a legacy workspace. The backup gate's kinds add
  `pq_seed`. `post_packet` sends a 1.2.0 packet; a born-native identity whose PQ words are missing or do not give its
  enc key is refused (never sent without the entry). `--same-key-as` carries a born-native source's PQ words and
  marker. `ops.register_join` opens Packet 2 with the PQ-seed bundle for a born-native identity and refuses, before
  any act, a Packet 2 whose keyring holds a non-v2 entry. `join-keys.json` records `enc_derivation` =
  `hkdf-sha256(pq-seed)/mnem-pq-enc-hybrid/v1` and `pq_native: {since}` for such a mint.
- `operator_vault`: the born-native marker `identity.json` `pq_native: {since: <ISO instant>}` (`PQ_NATIVE_FIELD`),
  written ONLY at creation through `init_identity(..., pq_native_since=...)` (refused for an existing record without
  it; `write_identity` refuses to add, change or drop it); readers `is_pq_native`, `pq_native_since`,
  `read_pq_native`. Never inferred from `keys/pq-words.json`. `required_backup_kinds(identity)` adds `pq_seed` for a
  born-native identity, and `is_backed_up` / `require_backed_up` / `record_backup`'s default kinds follow it.

## 0.23.0 — 2026-12-13

- `machine` 1.4.0 and `machine_capacity` 1.0.0 (machine-agents design, step MC1). Both are BOOK-LOCAL types of the
  directory book (`directory_machine.py`), so no YIP is involved: the `/ytypes/machine/` on yettagam.net is the fleet's
  inventory machine, a different type. (1) `machine` gains ONE optional `good_at`, the machine's free-form description
  in the person's own words, at most 280 characters (`DESCRIPTION_CHARS`). It is not called `description` because every
  yObj envelope already has that key (the generated "<m>, a machine of <who>"). `description_refusal` / `check_description`
  are the pure, BEST-EFFORT check that keeps specs out and says why (a guard rail: the person reads and approves the
  exact text, which is the real check). It refuses a number with a unit (16 GB, 16G, 3 GHz, 8-core, 14-inch), a
  spelled-out count of hardware (sixteen gigabytes, dual-core, two GPUs), RAM or memory next to a digit, an IPv4 or IPv6
  address, a URL or e-mail, a host name (`.local`, `.lan`, `localhost`, `.com` ...), a serial, UUID, MAC or long hex,
  mixed letter-digit or key-looking run, an OS or platform name (capitalised "Windows" only, so "big windows" is
  prose), a chip, memory type, device or machine model (M4, Ryzen, RTX, i7, A100, MacBook, DDR5, NVMe, Pixel 8 ...).
  The text must show exactly what it says: it must be in NFC (decomposed Korean or Vietnamese, the Kelvin and Ohm signs
  and reordered accents are refused), no character may be one NFKC changes into something with a letter or digit
  (ligatures, full-width and mathematical letters, Roman numerals, Kangxi radicals; Thai and Lao sara am, Armenian ew,
  ordinals, micro, digit super and subscripts and full-width digits are allowed), Latin small capitals, IPA look-alikes,
  click signs and the hyphen variants U+2010 to U+2012 are refused, no word may mix scripts (a word with Latin, Greek or Cyrillic letters may
  also hold only Han, kana, Hangul, Thai, Khmer, Lao and Burmese letters, one Indic, Georgian or Ethiopic suffix after a
  Latin word, or a short Arabic, Hebrew or one-letter Amharic prefix before one; a letter or digit of another script that draws like a Latin
  one is refused next to a Latin letter), the micro sign, the modifier quotes (U+02B9, 02BA, 02CB,
  02EE), primes, the horizontal bar, the tilde operator and a few more look-alikes are refused by name, U+02BC is accepted
  only between Cyrillic letters and U+02BB only between Latin letters or before a vowel at a word start (pixel-identical to an opening quote: an inherent
  limit, one bit per place), Thai and Lao sara am written in two pieces is refused, ™ ½ ¼ ¾ № Lao ໜ ໝ and squared emoji are accepted (a third copy of the text, with the characters NFKC changes
  turned into spaces and breaks between ASCII and other scripts, runs the spec checks so they cannot glue onto a spec word), double spaces are refused, and any Unicode
  format character (zero-width, bidi, soft hyphen, BOM, the tag block), filler, stray variation selector, control,
  private-use or unassigned character is refused (an emoji of the embedded table that this Python does not know yet is
  accepted: the table decides emoji). ZWNJ and ZWJ stay only where a language or a standard emoji sequence needs them:
  Persian ZWNJ between joining Arabic-script letters, the Sinhala touching forms, the Tamil KA+SSA and SA+RA ligatures
  and the old Malayalam chillu are accepted and do not count; Indic conjuncts after a virama and the standard emoji ZWJ
  pairs (a table of the standard families, couples, professions, gendered people, flags and the like; a rare standard
  sequence not in it is refused) are accepted and share one cap of 12 with U+FE0F, which is accepted only after a
  base of the standard emoji variation sequences (embedded Unicode 17 list: the iPhone ⭐️ ⚡️ ⚽️ ☕️ ⌛️ included) or a
  keycap base. A joiner that changes nothing (Arabic ZWJ, Tamil ZWNJ, Sinhala ZWNJ, a ZWNJ after
  waw or alef, two faces joined) is refused. Flag emoji built from tag characters are refused. The word checks run on an
  NFKD copy with accents dropped and runs of single characters joined ("16 G B"). Plain prose, other scripts and emoji
  pass; "48 kHz audio", "60 fps games", "x264" and "ISO27001" are prose. RESIDUAL, honestly: this is a best-effort guard
  rail because the person reads and approves the exact text. Can still pass: a spelled-out number outside the lists, a
  hyphenated host name, a word written entirely in look-alike letters of one script (about 5 to 12 bits), the Persian
  choice between the two forms of yeh and kaf in a word (about 20 to 30 bits, inherent), a choice among standard emoji
  look-alike forms (a few bits), and the positions of counted joiners in an emoji run: about 50 to 60 bits in all, about
  30 with the visible joiners uncounted; kana and Han look-alikes (ト and 卜, ー and 一) are accepted limits. Pixel-identical
  channels were found by rendering and closed; the person's approval is the real check. Results depend on the Python's Unicode data (3.13 has Unicode 15.1) for NFC and
  letter properties; the emoji tables are Unicode 17.
  `build_machine(..., good_at=)` writes the
  key only when given (a record without it is byte for byte a 1.3.0 record) and `_rebuilt` re-checks it, so
  `file_machine_address` and `retire_machine` keep it; `merge_record_copies` shows NO description when the two copies of
  a handle-owned machine disagree (finding `machine_description_differs`). (2) The registration bundle gains the same
  one optional key `good_at` (`BUNDLE_OPTIONAL_KEYS`, `build_machine_bundle(..., good_at=)`); a bundle without it is
  unchanged, so is its `bundle_sha256`; `read_machine_bundle` refuses a null, a spec-like or any other extra key. The
  text is NOT in the signed message: its integrity is the digest of the filed bytes. The bundle still carries no OS,
  model, CPU, memory or disk field (`spec` is what the room sends, `{}`). An older reader refuses a bundle that has the
  key, so the archivist moves its pin before the room sends one. (3) `machine_capacity` is one record per machine
  beside the machine record (`.../machines/<m>/capacity.yobj`, both paths for a handle-owned machine): the person's
  typed `budget_5h_tokens` and `budget_week_tokens` (whole tokens, 1 to 10^12, the week at least the 5-hour budget),
  `buffer_percent` (0 to 50), `set_by` (ss58 or handle) and `approved_at`. No default and no plan's number is in the
  code. `build_machine_capacity`, `file_machine_capacity` (active machine only; a refile is the new approval) and
  `read_machine_capacity` (fails closed: a hand-edited leaf, a leaf for another person or machine or with a `set_by` that is not the owner, two copies that disagree, or a machine that is not active read as no capacity); `set_by` must be the machine's owner (the person or the owning handle). The
  archivist's golden row for `machine` moves to 1.4.0 and `machine_capacity` gets one when it takes this version. No
  release number is chosen here.

- `agent_identity` 1.2.0 (machine-agents design, step PT1): five OPTIONAL properties the custodian writes about a
  commissioned agent, never the agent itself: `role` (`machine_agent`, `duet`), `purpose` (one sentence, at most 280
  characters), `scope` (`{namespaces?, books?}`, a plan of where it may be seated, not a seat), `capabilities[]` and
  `commissioned_by` (the person's handle). All five or none, so a 1.1.0 record is still a valid record and re-checks
  unchanged. `capabilities` is a CLOSED list (`work_codebook`, `open_pr`, `post_report`, `message_agents`, `review_pr`,
  `land_pr`, and Duet's `read_inbox`, `draft_assignment`, `draft_rule`); a role holds only its own; one identity never
  holds both an author capability (`work_codebook`, `open_pr`) and a reviewer one (`review_pr`, `land_pr`). Display and
  guidance only: the chain's seats stay the gate. `build_agent_identity` takes the five as optional keyword arguments
  and `_rebuilt` re-checks them, so `file_agent_identity` files the commission as a re-file of the same leaf.
  The archivist's golden row for `agent_identity` moves to 1.2.0 when it takes this version.
- `drive_types`: `.cube` (colour LUT, plain text) joins the `sidecars` category, judged by its bytes like `.srt`. `.rtf` stays refused.

## 0.22.0 — 2026-12-13

- `request` 1.24.0: ONE closed-vocabulary change. `kind` gained `decline_machine_deposit` (the admit-this-address design,
  `docs/design/admit-this-address.md` §4 in the archivist, step VA8): an active address of a machine invite's person
  says that ONE deposit through the invite is not theirs, without closing the invite (a revoke is per invite, and would
  also close the door for a machine that really is theirs). `target` is the invite id; params are exactly
  `{invite_id, address[, reason]}`, `address` being the depositing address and never the requester's own.
  This library only validates the shape. The archivist's delegability is a DENY-list
  (`NON_DELEGABLE_KINDS` in `physical/policy.py`, with `REQUEST_KINDS` imported from here), so a pin move WITHOUT adding
  `decline_machine_deposit` to that tuple would make the kind delegable automatically: the archivist MUST add it (with a
  not-in-`x:enum` test) in the same PR that moves the pin. That is a gate on the archivist half. No property change. The golden digest of `REQUEST_LOCAL_TYPE`
  and the kind count (51) change with it. Who may file it and whether that address deposited are the fulfilment's
  checks. This is the version after 0.21.0, so the 0.21.0 wheel the archivist pins privately (built from `28a0d2ba`, before this change) is never published under the same number.

## 0.21.0 — 2026-12-13

Behaviour change (post-quantum plan F4): new grants are sealed v2 by default.

- `keydelivery.deliver_key` now defaults to `hybrid=True`. When the requester has published a valid hybrid
  `enc_keys[]` entry (scheme `x25519+ml-kem-1024`, X25519 half equal to their `enc_key`), the grant is sealed
  with keywrap v2 and `schemes[recipient]` records `x25519+ml-kem-1024/v2`. A requester with no such key still
  gets a v1 grant, as before. `hybrid=False` forces v1.
- `keygrants.add_grant` is unchanged: it seals v2 exactly when given `hybrid_public`.
- Unchanged and still v1: mail, correspondence, escrow and the inline join keyring. They move in Q1.3.
- A reader opens a v2 leaf only if it is built from archivist code of 2026-12-06 or later (PRs #1199, #1205, #1206:
  scheme-aware `unwrap_content_key`, `recipient_private`) AND holds the 96-byte hybrid private key (the words or the
  seat's seed). Older readers cannot open v2 leaves; check every reader build before flipping a deployment. A v1
  blob in a leaf recorded v2 (or the reverse) is refused.
- `deliverable_hybrid_key` now accepts only an `enc_keys[]` entry whose `derivation` is `ENC_DERIVATION_MLKEM`,
  returns None when `enc_keys` is not a list, and returns None (so the grant is v1) when more than one distinct key
  matches the reader's X25519 half. The v1 fallback in `deliver_key` also covers a build without ML-KEM.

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
