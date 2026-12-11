# Moving a layer from the archivist into mnem-core, history kept

The order and the module lists are the plan's Appendix A and C (`docs/repo-boundaries-plan.md` in
mnem-archivist), copied as data into `scripts/layers.json`: layers `b11-pre-1` (`physical.channel_config`,
before layer 1), `b11-pre-2` (`physical.app_registry`, before layer 2) and `1` to `8`. Wave 0 (the five edge
cuts) is done in the archivist **before** any layer moves.

Nothing here pushes, tags or publishes. The archivist checkout you point at is only read; every write
happens in scratch clones.

## One-time tools

```bash
python3 -m venv /path/to/scratch-venv && /path/to/scratch-venv/bin/pip install git-filter-repo build
export PATH=/path/to/scratch-venv/bin:$PATH      # `git filter-repo --version` must work
```

## Layout the script uses

| archivist | mnem-core |
|---|---|
| `services/content/content/<m>.py`, `services/physical/physical/<m>.py` | `src/mnem_core/<m>.py` |
| `services/mnembook/mnembook/<m>.py` | `src/mnem_core/mnembook/<m>.py` (`mnembook.transport` and `content.transport` would clash flat) |
| `services/content/tests/test_<m>*.py` | `tests/test_<m>*.py` (a test goes to the **longest** module name it starts with: `test_commit_root.py` is `commit_root`'s) |
| `services/mnembook/tests/test_<m>*.py` | `tests/mnembook/test_<m>*.py` |
| `content/{schemas,taxonomies,wordlists}/` (with `--data`) | `src/mnem_core/{schemas,taxonomies,wordlists}/` |

The package `__init__` files are not moved (core has its own).

## The steps

```bash
A=/path/to/fresh/archivist/clone-of-origin-main   # read only here; the script refuses a local main that is behind origin/main
C=/path/to/mnem-core                              # clean tree, on scaffold or main
W=/path/to/scratch
M=$C/scripts/move_layer.py

python3 $M plan    --layer 1 --archivist $A                       # 1. what moves; lists helpers/fixtures the tests mention
python3 $M extract --layer 1 --archivist $A --work $W --auto-extras --core $C   # 2. fresh clone + git filter-repo -> $W/extract-1
python3 $M merge   --layer 1 --work $W --core $C                  # 3. branch move-layer-1 in mnem-core, history merged
```

Then, **in the archivist** (a clone, a new branch `core-layer-1`):

```bash
python3 $M shim --layer 1 --archivist-clone /path/to/archivist-clone --this-is-a-clone [--alias content.store]
```

`extract` also follows each file's earlier paths (`git log --follow --name-only`) so a file that was renamed
before it reached `services/...` keeps its older history, and writes `$W/commit-map-<layer>.txt` (old hash ->
new hash). A test that names a module that is not in core yet (a later layer, or one that never moves) is **held back**: it stays in
the archivist (as is a test that a staying test imports), runs there against the shims, and `plan` lists it. `--extra-path SRC:DEST` adds a file by hand; `--ref` picks another archivist branch (default `main`).

### What `shim` writes, per module

```python
from mnem_core.keywrap import *  # noqa
import mnem_core.keywrap as _m
__all__ = list(getattr(_m, '__all__', [n for n in dir(_m) if not n.startswith('_')]))
from mnem_core.keywrap import _ENC_INFO, _ENC_SALT   # private names other archivist code imports (measured)
del _m
```

The private-name scan reads the archivist's `.py` files with `ast` (`from content.m import _x`,
`from .m import _x` inside the package, `alias._x`) and also finds `"content.m._x"` strings. A name that tests
**patch** by string gets a `WARN`: a star shim re-exports the name but a patch on the old module does not reach core.
Pass `--alias content.m` for that module: the old name then *is* the core module (`sys.modules` alias).
The scan also finds `monkeypatch.setattr(mod, "_x")` and `patch.object(mod, "_x")`. On the real archivist, expect `WARN`s
for `http_pool`, `media_meta`, `store`, `endpoint_resolver`, `mnembook.client`: use `--alias` for them. Only
`services/<pkg>/tests` moves; tests elsewhere (archivist root `tests/`, e.g. `tests/test_http_pool.py`) stay
and are not reported: grep for the module names before merging. `--core` stops later layers re-extracting
helpers (`conftest.py`, vectors) that an earlier layer already put in core.
`shim` also `git rm`s the tests that moved and commits on `core-layer-<n>`.

## After a layer, by hand

1. In mnem-core, rewrite the moved tests' imports (`content.x` -> `mnem_core.x`, `mnembook.x` ->
   `mnem_core.mnembook.x`), add what the layer needs to `pyproject.toml`, run `make test`. Tests that touch a
   module of a later layer fail until that layer moves: expected.
2. In the archivist add `mnem-core` to the dependencies of the services that import the moved modules; run its
   suites (baseline) importing core.
3. Open the two PRs (mnem-core `move-layer-<n>`, archivist `core-layer-<n>`). Do not squash the mnem-core PR:
   squashing throws the history away; merge it with a merge commit.
4. `make build` gives a local wheel in `dist/`. Publishing it to get.mnem.com needs the person's word, per release.

## The dry run of 2026-12-08 (layer 1, throwaway clones, since discarded)

On archivist `origin/main` `bc056e6e`: 19 modules + 24 tests + 5 helpers/fixtures = 48 files; 163 commits
extracted in about 5 s. After the merge, `git log --follow` of `src/mnem_core/keywrap.py` shows 11 commits (the
archivist shows 11 for `services/content/content/keywrap.py`); `mnembook/client.py` 67 and 67;
`tests/test_store.py` 18 and 18; the oldest keywrap commit still has its 2026-06-24 date. Every moved
`src/` file is byte-identical to the archivist's. With the tests' imports rewritten, 585 passed; 9 failed and
2 test files could not be collected. Five of the failures and both collection errors name a module of a later
layer (`schema`, `leaf`, `rsync`, `code_release`, `metadata_policy`, `remote`) that is not in core yet; the
other four (`test_drive_types` x2, `test_media_meta_rich`, one `AssertionError`) were not investigated.
Found and fixed by the dry run: the private-name scan first missed relative imports
(`from .media_meta import _suffix`).

## Splitting a module, history kept (B11 wave b, 0.11.0)

`move_layer.py` moves whole files. A split (part of an archivist module moves, the rest stays) keeps history the
same way, in two commits: a `git filter-repo` of a fresh archivist clone at `origin/main` that keeps only the
source file and renames it to the new core name, merged with `--allow-unrelated-histories` (byte-identical to the
archivist's file at that commit), then one commit that cuts the file down to the half that moves. `git log
--follow` and `git blame` of the new file then reach the archivist commits that wrote each kept line.

```bash
git clone --no-local $A $W/extract && cd $W/extract && git checkout -B main <archivist origin/main sha>
git filter-repo --force --refs main \
  --path services/physical/physical/requests.py \
  --path-rename services/physical/physical/requests.py:src/mnem_core/request_record.py
cd $C && git fetch $W/extract main && git merge --allow-unrelated-histories --no-ff FETCH_HEAD
```

Wave b split `physical.domain_mapping` (its vocabulary: `domain_vocab`) and `physical.requests` (the record:
`request_record`). What stayed in the archivist imports the moved names back. An edge from the moved half to a
module that stays is injected, never imported: `respond_to_request(decision_checker=)` and
`register_params_validator("file_shelf_records", ...)`, and the core half refuses when nothing is injected.

## Whole files whose edges stay behind (B11 wave c, 0.13.0)

Wave c moved three whole files out of the archivist's `bootstrap` the same way (one `git filter-repo` with three
`--path-rename`s, merged byte-identical, then one commit that rewrites the imports): `plan.py` → `bootstrap_plan.py`,
`kilai_window.py` → `kilai_window.py`, `kilai.py` → `kilai_stacks.py` (core already has a `kilai`). Their edges to
code that stays are injected, and core refuses (`ValueError`) when nothing is:

- `stack_surface.register_stack_wiring(build_stack, index_factories)`: the archivist's `bootstrap.stack.build_stack`
  and the `IndexFactories` (the index's repository, outbox, pending heads, read-through and Datastore client, and
  the `PrincipalBook` inventory). Core imports and carries no index code. `kilai_stacks.build_stacks` reads both.
- `kilai_window.register_window_committer(commit_window)`: `bootstrap.session_commit.commit_window`.

`stack_surface.Stack` is a `runtime_checkable` Protocol of exactly the members the Reading Room and mnem cloud were
measured to touch; the archivist's `Stack` (which stays) satisfies it.

## Scripts that become modules (B11 wave d, 0.15.0)

Wave d moved six of the archivist's `ops/` scripts the same way (one `git filter-repo`, six `--path-rename`s, merged
byte-identical, then one commit that adapts them) into a new package, `mnem_core.ops`: `join-request.py` →
`join_request`, `register-join.py` → `register_join`, `file-request-kilai.py` → `file_request_kilai`,
`read-correspondence.py` → `read_correspondence`, `_vault_cli.py` → `vault_cli`, `kilai.py` → `kilai`. The adapting
commit drops each script's `sys.path` set-up, points its imports at core (`_vault_cli` → `mnem_core.ops.vault_cli`,
`physical.requests`' record names → `mnem_core.request_record`, `bootstrap.kilai` → `mnem_core.kilai_stacks`) and
changes nothing else. `vault_cli` still reads keys only through `mnem_core.operator_vault`.

`kilai`'s four edges to code that stays are injected through `mnem_core.ops.register_ops_edges`, and `ops_edge`
refuses (`ValueError`) when nothing is registered: `principal_book` (the request book, `physical.inventory`),
`pull_request_filer` (`physical.requests`), `pr_surface` (`bootstrap.pr_surface`) and `kilai_serve_script`
(`ops/kilai-serve.sh`).

The archivist keeps each script's path as a thin wrapper (`ops/_core_script.py`): run, imported by name or loaded by
path, the module is an alias of the core one, so a test's patch on the script reaches the core code.
