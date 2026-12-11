# Proposal: how mnem-core wheels are published and pinned

**Status (2026-12-08): the person approved the file layout (section 1) and the sha256 pins (section 3) ONLY. NOT approved or decided: how get.mnem.com serves the layout (option A or B, section 6), the signing key, mirror versus find-links. Publishing 0.1.0 (for 0.1.0 only) is approved to happen after the person has approved this plan, at the moment of upload. Nothing is uploaded or signed.** Publishing any
wheel needs the person's word per release (plan section 6, item 3). No wheel procedure exists today:
`docs/nightly-publish.md` in the Reading Room covers the room's zip only.

**Decision recorded (the person, 2026-12-08, relayed by the coordinating session):** release wave 1 now as
mnem-core 0.1.0. This supersedes plan Appendix F, item 4 ("first release waits for all eight waves") for this
release, so the Reading Room's B12 (depend on `mnem-core==X.Y.Z` instead of vendoring) moves to a later release.
Publishing 0.1.0 to get.mnem.com is approved for 0.1.0 only, **to happen after the person has approved this plan**, and at the moment of upload. The
archivist's `docs/repo-boundaries-plan.md` should get the same note (not edited from here).

## 1. Layout on get.mnem.com (PEP 503 simple index)

```
https://get.mnem.com/simple/                          project list (one line: mnem-core)
https://get.mnem.com/simple/mnem-core/                the project page: one <a> per file
https://get.mnem.com/simple/mnem-core/mnem_core-0.1.0-py3-none-any.whl
https://get.mnem.com/simple/mnem-core/mnem_core-0.1.0-py3-none-any.whl.sha256     (hex digest, one line)
https://get.mnem.com/simple/mnem-core/mnem_core-0.1.0-py3-none-any.whl.sig        (see 2)
https://get.mnem.com/simple/mnem-core/index.sig                                    (signature over the project page)
```

Each link on the project page carries its hash: `href="mnem_core-0.1.0-py3-none-any.whl#sha256=<hex>"`
and `data-requires-python="&gt;=3.11"`. Files are immutable: a published name is never replaced (a mistake is
a new version; yank with `data-yanked`). The files are static, but **get.mnem.com cannot serve them as they are**: it is the Cloud Run service `getmnem` over a private bucket, with no static serving. Making `/simple/` reachable needs either a new getmnem route plus a redeploy, or a different mechanism (section 6). Which one is not decided.
Version scheme: MAJOR.MINOR.PATCH (CONTRIBUTING.md); a contract change bumps MINOR at least.

## 2. Hash and signature

- **Integrity** is the sha256 in the link and in the pin (3): pip refuses a file that differs.
- **Authenticity** of the index: the publisher seat signs the project page and each wheel's digest, the same
  way `latest.json` is signed for code releases (`ops/release-code.py publish`, signing domain of its own,
  e.g. `mnem-core-wheel/v1`; the seed is read from the environment and never printed). The signature lets a
  consumer that wants more than TLS verify the digest; pip itself only checks the sha256.
- Reproducible builds: `SOURCE_DATE_EPOCH=<commit time> python -m build --wheel` gives the same sha256 twice
  (checked for 0.1.0), so anyone can rebuild the tag and compare with the published digest.
- Release record: also file a `release` record for each version in the release book, as the room's nightly does
  (the person decides; not needed for pip to work).
- Steps for one release, each a human gate: (1) version PR merged; (2) build from the merge commit; (3) show the
  file name, sha256 and destination to the person; (4) on their word, upload the wheel, `.sha256`, `.sig`, then
  regenerate and upload the project page and `index.sig`; (5) tag only if the person wants one.

## 3. How the archivist pins it

Decided for now: **find-links from a wheelhouse directory, no index URL in any pin.** In the archivist the wheel, its pin and
the hash lock of its dependencies live in `services/_wheels` (mnem-archivist PR 1334); images install with

```
pip install --require-hashes -r /wheels/mnem-core-deps.lock
pip install --no-index --find-links /wheels --no-deps --require-hashes -r /wheels/mnem-core.txt   # mnem-core==0.1.0 --hash=sha256:<hex>
```

so no resolver ever looks for `mnem-core` on an index and there is no dependency-confusion path for it in the images
and node installs. (Venvs and CI resolve `mnem-core` from the wheelhouse via `PIP_FIND_LINKS` but take its third-party
dependencies from PyPI without hashes.) When get.mnem.com serves a simple index, the same pins can point at it with
`--index-url` of a mirror that also serves PyPI; do **not** use `--extra-index-url` for a private name (a same-named PyPI
package with a higher version would win). Reserving the `mnem-core` name on PyPI is a follow-up for the person.

**Hashes for transitive dependencies.** `--require-hashes` applies to the whole install: once any requirement has
a hash, pip needs a hash for every package, including `blake3`, `cryptography`, `certifi` and their own
dependencies (`cffi`, `pycparser`). Generate the full set instead of writing it by hand:
`uv pip compile requirements.in --generate-hashes -o requirements.txt` (or `pip-compile --generate-hashes`)
per service and per platform (cryptography ships platform wheels: one lock per target, or list the hashes of
all wheels for the version). Keep the lock in the repo; bump it deliberately. Optional extras
(`chain`, `media`, `gcs`, ...) are pinned the same way only in the services that use them.

## 4. Open questions for the person

1. Approve the layout (1) and where it lives (the existing get.mnem.com bucket, a `simple/` prefix).
2. Which key signs (the publisher seat used for `latest.json`?) and whether `.sig` files are wanted at all
   beyond the sha256 pin.
3. (Answered: wave 1 as 0.1.0, see the decision above.)
4. `--index-url` (mirror) versus find-links in images, for the dependency-confusion point above.

## 5. Decisions so far (the person, 2026-12-08, relayed by the coordinating session)

- Release wave 1 now as **mnem-core 0.1.0** (see the decision at the top); publishing it to get.mnem.com is approved
  for 0.1.0 only, and the upload waits for the person's word at the moment of upload.
- Approved: the file layout of section 1 (a `simple/` prefix) and the sha256 pins of section 3, **and nothing more**. The
  serving mechanism (section 6, A or B) is NOT approved.
- **Not decided:** which key signs, and mirror (`--index-url`) versus find-links. Until decided: **no `.sig` is published and
  no signing key is used**; images install from a wheelhouse directory (find-links) in the archivist (mnem-archivist
  `services/_wheels`, PR 1334). The signing step is a follow-up.
- The 0.1.0 wheel: `mnem_core-0.1.0-py3-none-any.whl`, built from `9487d8fe` with `SOURCE_DATE_EPOCH` = that commit's time,
  sha256 `c6e7d31797753739769df6fbeb6cbf14b78566888f95c79ee1ad06bff85a43a8`. **Reproducible only with the same build tools:** the
  hash depends on the setuptools that built it (setuptools writes `Generator: setuptools (X)` into the WHEEL file; 82.0.1
  gives a different hash than 84.2.1). The tools are pinned in `scripts/build_wheel.sh` (`setuptools==84.2.1`, `build==1.6.1`,
  mnem-core PR 4), which reproduces this hash from `9487d8fe`.

## 6. What an upload to get.mnem.com actually requires (found 2026-12-08; read from code and docs only, no credential touched)

**The layout in section 1 is not "just files in the bucket".** get.mnem.com is the Cloud Run service `getmnem`
(mnem-archivist `services/getmnem`, docs/code-distribution-build-plan.md D3) in front of a **private** bucket
`gs://mnem-releases/`. It serves only its listed routes (link downloads, `/reading-room/*`, release lines
`/<product>/<channel>/...`, `/health`); there is no static file serving, and "nothing is ever unauthenticated" except
the room feed (`public/reading-room/`). So `https://get.mnem.com/simple/...` would 404 even with the files uploaded.

Two ways to make the approved layout real; the person chooses:

- **(A) Add a public route to getmnem** for `GET /simple/` and `/simple/mnem-core/...`, reading a new
  `public/simple/` prefix of the bucket (the same pattern as `public/reading-room/`: public, counted nowhere, name-checked
  by a regex). That is a code change in the archivist's `services/getmnem` and a **Cloud Run redeploy** (the person's gate). It
  needs explicit routes for both `/simple/` and `/simple` (and the trailing-slash form of `/simple/mnem-core/`): pip and
  PEP 503 clients expect the slash form, and a router that only knows one form redirects or 404s.
  Files are served by a short signed-URL redirect or proxied (a wheel is ~140 KB, far under the 32 MiB cap).
- **(B) Use an existing route**: file the wheel as a release record on the release line `mnem-core/wheels`
  (`/<product>/<channel>/<YYYY-MM>/<DD>/<name>` redirects to a signed URL; `.sha256` is served). No getmnem code change, but
  it needs (1) the nightly's release-book filing (a signed `release` record, a chain write) and (2) a change to the Cloud
  Run service's `GETMNEM_RELEASE_LINES` setting to list `mnem-core/wheels` (getmnem answers only the release lines it is
  configured for; any other first segment is a 404). It gives no PEP 503 index page; pip could use it only through a
  hand-made find-links HTML page.

**The upload itself (option A)**, per `ops/release-code.py` (which reaches the bucket through the **operator's own gcloud
auth**; no key file, nothing printed), would be, from the operator's Mac:

```bash
B=gs://mnem-releases/public/simple/mnem-core
W=mnem_core-0.1.0-py3-none-any.whl
gcloud storage cp "$W" "$B/$W" --content-type=application/octet-stream --no-clobber
printf '%s  %s\n' c6e7d31797753739769df6fbeb6cbf14b78566888f95c79ee1ad06bff85a43a8 "$W" > "$W.sha256"
gcloud storage cp "$W.sha256" "$B/$W.sha256" --content-type=text/plain --no-clobber
gcloud storage cp index.html "$B/index.html" --content-type=text/html            # the PEP 503 project page
gcloud storage cp simple-index.html gs://mnem-releases/public/simple/index.html --content-type=text/html
```

Who holds access: the operator account that runs `gcloud` on the release Mac (the same one `ops/release-code.py`
and the room's nightly use); getmnem's service account only reads. The agent sessions hold none, and none of these
commands has been run. The project page links the wheel with `#sha256=<hex>` and `data-requires-python="&gt;=3.11"`
(section 1).

## 7. Open items

1. Choose (A) or (B) above (A is the one that gives pip a real index).
2. Signing key for `.sig` / `index.sig` (follow-up; nothing is signed now).
3. Mirror versus find-links for images (find-links is in use meanwhile, from `services/_wheels`).
4. Reserve the `mnem-core` name on PyPI (dependency confusion, section 3).
5. The archivist's `docs/repo-boundaries-plan.md` should carry the decision note of the top of this file.
