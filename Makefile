# Local only. Nothing here uploads anything: publishing a wheel to get.mnem.com needs the
# person's word, per release, and is done by hand outside this repository.
PY ?= python3

.PHONY: build test clean
build:
	./scripts/build_wheel.sh        # pinned build tools + SOURCE_DATE_EPOCH: reproducible, local only
	@ls -l dist/

test:
	$(PY) -m pytest -q

clean:
	rm -rf dist build src/*.egg-info .pytest_cache
