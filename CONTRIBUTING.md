# Contributing

mnem-core is the protocol library. If two products must agree on the bytes, it belongs here; if only
one runs it, it does not.

**Contract changes need two things in the same PR:**

1. the golden vector under `contracts/` updated (a changed input/output is the point of the vector;
   the test fails until you do it on purpose), and
2. the record type's `$version` bumped (the marker is `$version` on the type, stamped on each record
   as `ytype_version`; there is no second version field). Things without a marker get one as the plan
   says (`format`, `schema`, a contract header). Core's own version is MAJOR.MINOR.PATCH.

(The versioning rule of the repository-boundaries plan, section 3, kept in the mnem Archivist repository.)

Other rules:

- No key, vault, seed or token in the repo, in a test, or in a vector.
- Modules move in from the archivist **with history**, layer by layer: `docs/moving-a-layer.md`.
- Build wheels locally with `make build`. Never upload one; publishing needs the person's word per release.
- No CI configuration that publishes.
