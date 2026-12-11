"""The request RECORD and the domain_mapping VOCABULARY split from the archivist (B11 wave b).

The golden values were produced by the archivist's own `physical.requests` / `physical.domain_mapping` at
origin/main 59ce4992, before the split: the same calls must give the same bytes here. The request type's version
and its kinds must not move with the split.
"""
import hashlib
import json

import pytest

from mnem_core import domain_vocab as dv
from mnem_core import request_record as r


def test_the_vocabulary_is_the_archivists():
    assert dv.TIERS == ("testnet", "mainnet")
    assert dv.RESOURCE_KINDS == ("service", "book", "endpoint")
    assert dv.normalize_host(" Foo.EXAMPLE.org. ") == "foo.example.org"
    assert dv._FQDN_RE.match("a.example.org") and not dv._FQDN_RE.match("-a.example.org")


def test_the_request_type_did_not_move():
    assert r.REQUEST_YTYPE == "/ytypes/request/"
    assert r.REQUEST_LOCAL_TYPE["$version"] == "1.23.0"
    digest = hashlib.sha256(json.dumps(r.REQUEST_LOCAL_TYPE, sort_keys=True).encode()).hexdigest()
    assert digest == "2fea0713a66d1461a1f78d0edd209d6d86d4cbe60151269c05c3f6f1cf6a0a29"
    assert len(r.REQUEST_KINDS) == 50 and len(set(r.REQUEST_KINDS)) == 50


def test_build_request_gives_the_archivists_uuids():
    a = r.build_request("grant_balance", "5Target", "5Req", created_at="2026-12-10T00:00:00Z", amount=7)
    b = r.build_request("message", "5Target", "5Req", created_at="2026-12-10",
                        params={"body": "hi", "subject": "s"}, in_reply_to="u-1")
    c = r.build_request("link_domain", "foo.example.org", "5Req", created_at="2026-12-10",
                        params={"host": "foo.example.org", "resource_id": "x", "resource_kind": "service",
                                "tier": "testnet"})
    assert a["uuid"] == "f7327219-7e7b-50c2-ba99-d352b6f11231"
    assert b["uuid"] == "78ce5bad-9800-5936-86ee-60fc76ac9c4c"
    assert c["uuid"] == "0b335849-e15e-5a35-9834-6304f4728cc6"


def test_link_domain_reads_the_shared_vocabulary():
    with pytest.raises(ValueError):
        r.build_request("link_domain", "foo.example.org", "5Req", created_at="2026-12-10",
                        params={"host": "foo.example.org", "resource_id": "x", "tier": "staging"})


def test_the_path_helpers():
    assert r.shard_path("2026-12-10", "u") == "/requests/2026-12/10/u.yobj"
    assert r.pr_shard_path("bk", 3) == "/requests/bk/pull-requests/3.yobj"
    assert r.pr_number_from_path("/requests/bk/pull-requests/12.yobj") == 12


def test_a_decision_is_never_recorded_unchecked():
    req = r.build_request("grant_balance", "5Target", "5Req", created_at="2026-12-10", amount=7)
    with pytest.raises(ValueError, match="decision_checker"):
        r.respond_to_request(req, "ok", at="2026-12-10T01:00:00Z", decision={"any": "thing"})
    seen = {}

    def checker(decision, *, request_uuid, status):
        seen.update(decision=decision, request_uuid=request_uuid, status=status)
        return {"decided_by": "5Phone", "decision_proof": {"p": 1}}

    out = r.respond_to_request({**req, "decided_by": "stale"}, "ok", at="2026-12-10T01:00:00Z",
                               status="rejected", decision={"d": 1}, decision_checker=checker)
    assert seen == {"decision": {"d": 1}, "request_uuid": req["uuid"], "status": "rejected"}
    assert out["decided_by"] == "5Phone" and out["decision_proof"] == {"p": 1} and out["status"] == "rejected"


def test_a_stale_proof_is_dropped_without_a_decision():
    req = r.build_request("grant_balance", "5Target", "5Req", created_at="2026-12-10", amount=7)
    out = r.respond_to_request({**req, "decided_by": "x", "decision_proof": {}}, "ok", at="2026-12-10T01:00:00Z")
    assert "decided_by" not in out and "decision_proof" not in out and out["status"] == "closed"


def test_an_unregistered_params_wall_refuses(monkeypatch):
    monkeypatch.setattr(r, "PARAMS_VALIDATORS", {})
    with pytest.raises(ValueError, match="params validator"):
        r.build_request("file_shelf_records", "t", "5Req", created_at="2026-12-10", params={})
    calls = []
    r.register_params_validator("file_shelf_records", lambda params, target: calls.append((params, target)))
    r.build_request("file_shelf_records", "t", "5Req", created_at="2026-12-10", params={"k": 1})
    assert calls == [({"k": 1}, "t")]
