#!/bin/sh
# Build the wheel reproducibly, LOCALLY. Never uploads: publishing needs the person's word, per release.
#
#   scripts/build_wheel.sh            # builds HEAD's tree into dist/
#
# The wheel's bytes depend on the build tool: setuptools writes its own version into the WHEEL file
# (`Generator: setuptools (X)`), so another setuptools gives another sha256. Both tools are therefore pinned here;
# change the pins only together with a new release, and say so in the release notes.
# SOURCE_DATE_EPOCH is the commit time of HEAD, so the same commit always gives the same file.
# The zip stores each file's mode, and setuptools gives the files it copies the mode the umask allows. So the script sets
# umask 022 itself and builds a `git archive` of HEAD (modes normalised): the file depends neither on the builder's umask
# nor on untracked files.
set -eu
umask 022
SETUPTOOLS=84.2.1
BUILD=1.6.1
cd "$(dirname "$0")/.."
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then echo "tree is not clean: build from a commit" >&2; exit 1; fi
PY=${PY:-python3}
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
"$PY" -m venv "$TMP/venv"
"$TMP/venv/bin/pip" install -q "setuptools==$SETUPTOOLS" "build==$BUILD"
EPOCH=$(git log -1 --format=%ct)
mkdir "$TMP/src"
git archive HEAD | tar -x -p -C "$TMP/src"
chmod -R u=rwX,go=rX "$TMP/src"
(cd "$TMP/src" && SOURCE_DATE_EPOCH=$EPOCH "$TMP/venv/bin/python" -m build --wheel --no-isolation --outdir "$TMP/out" .)
rm -rf dist
mkdir dist
cp "$TMP"/out/*.whl dist/
shasum -a 256 dist/*.whl
