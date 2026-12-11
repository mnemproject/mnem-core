"""Make the sibling `physical` package importable for the endpoint-resolver tests (sys.path, not an
install) — mirrors services/physical/tests/conftest.py and services/app-runtime/tests/conftest.py's
approach for their own siblings. (The `content` package itself is on the path via pyproject's
pythonpath=["."].)

Why the sibling is needed: `content.endpoint_resolver` is the CLIENT half of the chain-published endpoint
binding, and tests/test_endpoint_resolver.py feeds it store bytes built by the real PRODUCER,
`physical.channel_config.build_channel_config`, rather than a reimplementation — so the precedence
(override → deployment core → static) and the 421 re-read are pinned against exactly what the writer
emits. Without this the whole module dies at collection with ModuleNotFoundError. That module imports only
stdlib, so the suite stays offline and content's `test` extra needs nothing added.

`physical` is the only entry: tests/test_capdelivery.py also reaches for a sibling (`index.capability`, to
verify a delivered token against the real minter instead of a copy of its HMAC) but inserts that path
itself, inline at the import site.
"""
import os
import sys

_SERVICES = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # .../services
for _svc in ("physical",):
    _p = os.path.join(_SERVICES, _svc)
    if _p not in sys.path:
        sys.path.insert(0, _p)
