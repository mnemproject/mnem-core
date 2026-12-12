"""The DISPOSABLE AGENT identity kind (0.20.0): a scheduled task's or a cloud session's own wallet, never backed up.

What is pinned: an agent recorded by `init_agent_identity` carries `kind: "agent"`, `disposable: true` and the
decision (who set it, when); it passes the backup gate with no ack, in the vault model and on the join flow's
release path; an operator with no ack still refuses with the SAME message, byte for byte; no existing identity of
another kind can be turned into an agent, through any writer; a record that only looks disposable opens nothing;
the exemption has no CLI flag; listings and VAULT.md label the kind.
"""
from __future__ import annotations

import json
import os

import pytest

from mnem_core import operator_vault as ov
from mnem_core.ops import join_request as jr
from mnem_core.ops import vault_cli as vcli

DEP = "family"
ALICE = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
BOB = "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty"
NOW = "2026-12-11T09:00:00Z"
ENC = "ab" * 32


@pytest.fixture
def root(tmp_path, monkeypatch):
    r = str(tmp_path / "vault")
    monkeypatch.setenv(ov.VAULT_ENV, r)
    ov.init_vault(r)
    return r


def _agent(root, label="triage", ss58=ALICE, **kw):
    kw.setdefault("set_by", "operator (scheduled-task provisioner)")
    kw.setdefault("now", NOW)
    return ov.init_agent_identity(root, DEP, label=label, ss58=ss58, enc_public_hex=ENC, **kw)


def _ctx(root, name):
    return ov.choose(root, DEP, name)


# ---- the record --------------------------------------------------------------------------------------------

def test_the_agent_record_carries_the_kind_the_flag_and_the_decision(root):
    name = _agent(root, reason="if it is lost it is fine")
    rec = ov.read_identity(root, DEP, name)
    assert rec["kind"] == "agent" and rec["disposable"] is True
    assert rec["disposable_decision"] == {"set_by": "operator (scheduled-task provisioner)", "set_at": NOW,
                                          "reason": "if it is lost it is fine"}
    assert rec["backed_up"] == []
    assert ov.is_disposable_agent(rec) and ov.identity_kind(rec) == ov.AGENT


def test_the_decision_names_who_set_it(root):
    for bad in ("", "   ", None):
        with pytest.raises(ov.VaultError, match="WHO set it"):
            ov.init_agent_identity(root, DEP, label="x", ss58=ALICE, set_by=bad)
    assert ov.list_identities(root, DEP) == []


def test_a_rerun_keeps_the_decision_first_recorded(root):
    name = _agent(root)
    again = _agent(root, set_by="someone else", now="2027-01-01T00:00:00Z")
    assert again == name
    assert ov.read_identity(root, DEP, name)["disposable_decision"]["set_by"] == "operator (scheduled-task provisioner)"
    # the minting flows' plain merge (init_identity, kind not passed) keeps the agent record whole
    ov.init_identity(root, DEP, label="triage", ss58=ALICE, profile={"full_name": "triage"})
    assert ov.is_disposable_agent(ov.read_identity(root, DEP, name))


# ---- the gate ----------------------------------------------------------------------------------------------

def test_a_disposable_agent_passes_the_gate_with_no_ack(root):
    name = _agent(root)
    got = ov.require_backed_up(_ctx(root, name))
    assert got["disposable"] is True and got["kind"] == "agent"
    assert got["decision"]["set_by"] == "operator (scheduled-task provisioner)"
    assert ov.read_identity(root, DEP, name)["backed_up"] == []          # nothing is written as an ack


def test_an_operator_without_an_ack_refuses_with_the_same_message_byte_for_byte(root):
    name = ov.init_identity(root, DEP, label="sam", ss58=BOB)
    with pytest.raises(ov.NotBackedUp) as e:
        ov.require_backed_up(_ctx(root, name))
    assert str(e.value) == (
        f"identity {name!r} on {DEP!r} has no backup ack covering ['sr25519_seed', 'x25519_enc_key'] — its sr25519 "
        f"mnemonic and X25519 private key are UNRECOVERABLE if this machine dies. Back the keys up off-system, "
        f"then record where: record_backup(root, {DEP!r}, {name!r}, where='<...>').")


def test_an_operator_with_an_ack_still_passes_as_before(root):
    name = ov.init_identity(root, DEP, label="sam", ss58=BOB)
    ack = ov.record_backup(root, DEP, name, where="offline USB in the safe", now=NOW)
    assert ov.require_backed_up(_ctx(root, name)) == ack


def test_a_machine_identity_is_still_refused(root):
    name = ov.init_identity(root, DEP, label="laptop", ss58=BOB, kind=ov.MACHINE)
    with pytest.raises(ov.MachineKeyRefused):
        ov.require_backed_up(_ctx(root, name))


@pytest.mark.parametrize("edit", [
    {"kind": "agent"},                                                             # no flag, no decision
    {"kind": "agent", "disposable": True},                                         # no decision
    {"kind": "agent", "disposable": "true", "disposable_decision": {"set_by": "x", "set_at": NOW}},
    {"kind": "agent", "disposable": True, "disposable_decision": {"set_by": "", "set_at": NOW}},
    {"kind": "agent", "disposable": True, "disposable_decision": {"set_by": "x"}},
    {"disposable": True, "disposable_decision": {"set_by": "x", "set_at": NOW}},     # an operator, "disposable"
])
def test_a_record_that_only_looks_disposable_opens_nothing(root, edit):
    name = ov.init_identity(root, DEP, label="sam", ss58=BOB)
    path = os.path.join(ov.identity_dir(root, DEP, name), ov.IDENTITY_NAME)
    with open(path, encoding="utf-8") as f:
        rec = json.load(f)
    rec.update(edit)
    with open(path, "w", encoding="utf-8") as f:                                   # a hand edit, past every writer
        json.dump(rec, f)
    assert not ov.is_disposable_agent(rec)
    with pytest.raises(ov.NotBackedUp):
        ov.require_backed_up(_ctx(root, name))


# ---- no flip -----------------------------------------------------------------------------------------------

def test_an_existing_operator_cannot_be_made_an_agent(root):
    name = ov.init_identity(root, DEP, label="sam", ss58=BOB)
    before = ov.read_identity(root, DEP, name)
    with pytest.raises(ov.VaultError, match="kind is fixed"):
        ov.init_agent_identity(root, DEP, label="sam", ss58=BOB, set_by="anyone")
    with pytest.raises(ov.VaultError):                                             # init_identity never takes it
        ov.init_identity(root, DEP, label="sam", ss58=BOB, kind=ov.AGENT)
    flipped = dict(before, kind="agent", disposable=True, disposable_decision={"set_by": "x", "set_at": NOW})
    with pytest.raises(ov.VaultError, match="not rewritten"):
        ov.write_identity(root, DEP, name, flipped)
    with pytest.raises(ov.VaultError, match="not rewritten"):                      # nor half of it
        ov.write_identity(root, DEP, name, dict(before, disposable=True))
    assert ov.read_identity(root, DEP, name) == before
    with pytest.raises(ov.NotBackedUp):
        ov.require_backed_up(_ctx(root, name))


def test_the_same_address_under_another_label_is_not_a_way_round(root):
    ov.init_identity(root, DEP, label="sam", ss58=BOB)
    with pytest.raises(ov.VaultError, match="already holds this key as operator"):
        ov.init_agent_identity(root, DEP, label="sam-agent", ss58=BOB, set_by="anyone")


def test_nor_another_ss58_prefix_or_another_deployment(root):
    from scalecodec.utils.ss58 import ss58_decode, ss58_encode
    ov.init_identity(root, DEP, label="sam", ss58=BOB)
    polkadot_bob = ss58_encode(ss58_decode(BOB), ss58_format=0)
    assert polkadot_bob != BOB
    with pytest.raises(ov.VaultError, match="already holds this key"):
        ov.init_agent_identity(root, DEP, label="sam-agent", ss58=polkadot_bob, set_by="anyone")
    with pytest.raises(ov.VaultError, match="already holds this key"):
        ov.init_agent_identity(root, "other-archive", label="sam", ss58=BOB, set_by="anyone")
    assert ov.list_identities(root, DEP) == ["sam--5fhnew46"]


def test_an_agent_key_is_never_recorded_again_as_another_kind(root):
    from scalecodec.utils.ss58 import ss58_decode, ss58_encode
    _agent(root)
    polkadot_alice = ss58_encode(ss58_decode(ALICE), ss58_format=0)
    for dep, ss58, kind in ((DEP, polkadot_alice, None), ("other-archive", ALICE, None),
                            ("other-archive", polkadot_alice, ov.MACHINE)):
        with pytest.raises(ov.VaultError, match="holds this key as a disposable agent"):
            ov.init_identity(root, dep, label="sam", ss58=ss58, kind=kind)
    assert ov.list_identities(root, "other-archive") == []
    assert ov.list_identities(root, DEP) == ["triage--5grwvaef"]


def test_an_agent_key_may_be_an_agent_on_another_deployment(root):
    _agent(root)
    ov.init_agent_identity(root, "other-archive", label="triage", ss58=ALICE, set_by="provisioner")
    assert ov.is_disposable_agent(ov.read_identity(root, "other-archive", "triage--5grwvaef"))


@pytest.mark.parametrize("content", [None, "{}", "[]", "null", "0", '""'])
def test_a_missing_or_blank_record_is_never_adopted_as_an_agent(root, content):
    name = ov.init_identity(root, DEP, label="sam", ss58=BOB, enc_public_hex=ENC)
    ov.write_join_keys(root, DEP, name, {"sr25519_address": BOB, "sr25519_mnemonic": "a person's words",
                                          "enc_public_hex": ENC, "enc_private_hex": "cd" * 32, "profile": {}})
    path = os.path.join(ov.identity_dir(root, DEP, name), ov.IDENTITY_NAME)
    os.remove(path)
    if content is not None:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    with pytest.raises(ov.VaultError):
        ov.init_agent_identity(root, DEP, label="sam", ss58=BOB, set_by="anyone")
    with pytest.raises(ov.VaultError):
        ov.write_identity(root, DEP, name, {"label": "sam", "ss58": BOB, "kind": "agent", "disposable": True,
                                            "disposable_decision": {"set_by": "x", "set_at": NOW}})
    assert not ov.is_disposable_agent(ov.read_identity_safe(root, DEP, name))


def test_write_identity_never_creates_an_agent(root):
    os.makedirs(ov.identity_dir(root, DEP, "bot--5grwvaef"))
    with pytest.raises(ov.VaultError, match="only by init_agent_identity"):
        ov.write_identity(root, DEP, "bot--5grwvaef", {"label": "bot", "ss58": ALICE, "kind": "agent",
                                                       "disposable": True,
                                                       "disposable_decision": {"set_by": "x", "set_at": NOW}})


def test_one_is_not_true(root):
    name = _agent(root)
    path = os.path.join(ov.identity_dir(root, DEP, name), ov.IDENTITY_NAME)
    with open(path, encoding="utf-8") as f:
        rec = json.load(f)
    rec["disposable"] = 1
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rec, f)
    assert not ov.is_disposable_agent(rec)
    with pytest.raises(ov.VaultError, match="not rewritten"):
        ov.write_identity(root, DEP, name, dict(rec, disposable=True))


@pytest.mark.parametrize("kw", [{"set_by": "x\n### injected"}, {"reason": "a\rb"}, {"now": " "},
                                {"now": "garbage"}])
def test_the_decision_fields_are_checked(root, kw):
    with pytest.raises(ov.VaultError):
        _agent(root, **kw)
    assert ov.list_identities(root, DEP) == []


def test_a_custodian_record_cannot_be_made_an_agent(root):
    name = ov.init_identity(root, DEP, label="cust", ss58=BOB)
    path = os.path.join(ov.identity_dir(root, DEP, name), ov.IDENTITY_NAME)
    with open(path, encoding="utf-8") as f:
        rec = json.load(f)
    rec["kind"] = "custodian"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rec, f)
    with pytest.raises(ov.VaultError):
        ov.init_agent_identity(root, DEP, label="cust", ss58=BOB, set_by="anyone")
    with pytest.raises(ov.VaultError, match="not rewritten"):
        ov.write_identity(root, DEP, name, dict(rec, kind="agent", disposable=True,
                                                disposable_decision={"set_by": "x", "set_at": NOW}))


def test_an_agent_cannot_lose_its_mark_or_change_its_decision(root):
    name = _agent(root)
    rec = ov.read_identity(root, DEP, name)
    for bad in ({k: v for k, v in rec.items() if k != "kind"},
                dict(rec, disposable=False),
                dict(rec, disposable_decision=dict(rec["disposable_decision"], set_by="someone else"))):
        with pytest.raises(ov.VaultError, match="not rewritten"):
            ov.write_identity(root, DEP, name, bad)
    ov.write_identity(root, DEP, name, dict(rec, status="retired"))                 # other fields still change


def test_a_machine_cannot_be_made_an_agent(root):
    name = ov.init_identity(root, DEP, label="laptop", ss58=BOB, kind=ov.MACHINE)
    with pytest.raises(ov.VaultError):
        ov.init_agent_identity(root, DEP, label="laptop", ss58=BOB, set_by="anyone")
    assert ov.is_machine(ov.read_identity(root, DEP, name))


# ---- an agent does an operator's acts ----------------------------------------------------------------------

def test_an_agent_binds_where_an_operator_is_needed(root):
    name = _agent(root)
    assert ov.choose(root, DEP, None, kind=ov.OPERATOR).identity == name
    assert ov.acts_as(ov.read_identity(root, DEP, name), ov.OPERATOR)
    assert not ov.acts_as(ov.read_identity(root, DEP, name), ov.CUSTODIAN)
    ov.init_identity(root, DEP, label="sam", ss58=BOB)
    with pytest.raises(ov.AmbiguousChoice):                                        # never a guess between them
        ov.choose(root, DEP, None, kind=ov.OPERATOR)
    with pytest.raises(ov.KindRefused):                                            # never the custodian
        ov.choose(root, DEP, name, kind=ov.CUSTODIAN)


def test_vault_cli_binds_an_agent_seat_and_builds_its_env(root, tmp_path):
    import argparse
    name = _agent(root)
    ctx = vcli.bind(argparse.Namespace(vault=root, deployment=DEP, identity=None), seat=ALICE, follow_active=False)
    assert ctx.identity == name
    assert isinstance(vcli.env_from_context(ctx, {}), dict)
    with pytest.raises(vcli.Refusal):                                              # a custodian act still refuses
        vcli.bind(argparse.Namespace(vault=root, deployment=DEP, identity=None), seat=ALICE, follow_active=False,
                  kind=ov.CUSTODIAN)


def test_a_machine_is_still_refused_as_an_operator_beside_an_agent(root):
    _agent(root)
    m = ov.init_identity(root, DEP, label="laptop", ss58=BOB, kind=ov.MACHINE)
    assert m not in ov.list_identities(root, DEP, kind=ov.OPERATOR)
    with pytest.raises(ov.KindRefused):
        ov.choose(root, DEP, m, kind=ov.OPERATOR)


# ---- the join flow's release path --------------------------------------------------------------------------

def _workspace(tmp_path, root, name, ss58):
    ws = str(tmp_path / "ws")
    ov.write_join_keys(root, DEP, name, {"sr25519_address": ss58, "sr25519_mnemonic": "not a real mnemonic",
                                          "enc_public_hex": ENC, "enc_private_hex": "cd" * 32, "profile": {}})
    vcli.write_workspace_seat(ws, deployment=DEP, identity=name, address=ss58, root=root)
    return ws


def test_the_join_release_path_lets_a_disposable_agent_through(root, tmp_path, capsys):
    name = _agent(root)
    ws = _workspace(tmp_path, root, name, ALICE)
    assert jr.main(["--name", DEP, "--dep", ws, "--vault", root]) == 0
    out = capsys.readouterr().out
    assert f"# Join request — `{DEP}`" in out and ALICE in out


def test_the_join_release_path_still_refuses_an_operator_without_an_ack(root, tmp_path, capsys):
    name = ov.init_identity(root, DEP, label="sam", ss58=BOB, enc_public_hex=ENC)
    ws = _workspace(tmp_path, root, name, BOB)
    with pytest.raises(vcli.Refusal) as e:
        jr.main(["--name", DEP, "--dep", ws, "--vault", root])
    assert str(e.value).startswith(f"identity {name!r} on {DEP!r} has no backup ack covering")
    assert "Join request" not in capsys.readouterr().out


def test_there_is_no_flag_for_the_exemption(root, tmp_path):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), pytest.raises(SystemExit):
        jr.main(["--help"])
    help_text = buf.getvalue().lower()
    assert "agent" not in help_text and "disposable" not in help_text
    import inspect
    import re
    for fn in (ov.is_disposable_agent, ov.require_backed_up, ov.init_agent_identity, ov.acts_as):
        assert "environ" not in inspect.getsource(fn), fn.__name__                # the record decides, nothing else
    for mod in (jr, vcli, ov):                                                     # and no env switch anywhere
        src = open(mod.__file__, encoding="utf-8").read()
        env_names = re.findall(r"environ(?:\.get\(|\[)\s*[\"']([A-Za-z0-9_]+)", src)
        assert not [n for n in env_names if "AGENT" in n.upper() or "DISPOSABLE" in n.upper()]


# ---- listings and VAULT.md ---------------------------------------------------------------------------------

def test_kind_labels(root):
    agent = ov.read_identity(root, DEP, _agent(root))
    op = ov.read_identity(root, DEP, ov.init_identity(root, DEP, label="sam", ss58=BOB))
    assert ov.kind_label(agent) == "agent (disposable)"
    assert ov.kind_label(op) == "operator"
    assert ov.kind_label({"kind": "agent"}) == "agent"
    assert ov.kind_label({"kind": "machine"}) == "machine"
    assert ov.kind_label({"kind": "custodian"}) == "custodian"
    assert ov.kind_label({"kind": "wizard"}) == "unknown kind 'wizard'"


def test_list_identities_with_kind_labels(root):
    a = _agent(root)
    s = ov.init_identity(root, DEP, label="sam", ss58=BOB)
    assert ov.list_identities(root, DEP, with_kind=True) == sorted([(a, "agent (disposable)"), (s, "operator")])
    assert ov.list_identities(root, DEP) == sorted([a, s])                          # the default shape is unchanged


def test_vault_md_labels_the_kind(root):
    a = _agent(root)
    s = ov.init_identity(root, DEP, label="sam", ss58=BOB)
    md = ov.render_vault_md(root, now=NOW)
    agent_block = md.split(f"### {a}")[1].split("###")[0]
    op_block = md.split(f"### {s}")[1].split("###")[0]
    assert "- kind: agent (disposable)" in agent_block
    assert "disposable agent — never backed up, by decision of operator (scheduled-task provisioner) at " + NOW \
        in agent_block
    assert "- kind: operator" in op_block and "**NOT BACKED UP**" in op_block


# ---- pins found by the gate's mutation pass ----------------------------------------------------------------

def test_init_identity_never_takes_the_agent_kind_on_a_fresh_dir(root):
    with pytest.raises(ov.VaultError, match="init_agent_identity"):
        ov.init_identity(root, DEP, label="bot", ss58=ALICE, kind=ov.AGENT)
    assert not os.path.exists(ov.identity_dir(root, DEP, ov.identity_dirname("bot", ALICE)))


def test_only_an_operator_listing_includes_an_agent(root):
    a = _agent(root)
    m = ov.init_identity(root, DEP, label="laptop", ss58=BOB, kind=ov.MACHINE)
    assert ov.list_identities(root, DEP, kind=ov.OPERATOR) == [a]
    assert ov.list_identities(root, DEP, kind=ov.MACHINE) == [m]
    assert ov.list_identities(root, DEP, kind=ov.CUSTODIAN) == []
    assert ov.list_identities(root, DEP, kind=ov.AGENT) == [a]


# ---- 0.20.1: the vault-wide key scans skip a folder they cannot read -----------------------------------------

def _junk_deployment(root):
    os.makedirs(os.path.join(ov.deployments_dir(root), "a..b", "identities", "x--12345678"))


def _corrupt_identity(root, dep="broken-archive"):
    d = os.path.join(ov.deployments_dir(root), dep, "identities", "ghost--5grwvaef")
    os.makedirs(d)
    with open(os.path.join(d, ov.IDENTITY_NAME), "w", encoding="utf-8") as f:
        f.write("{not json")


@pytest.mark.parametrize("junk", [_junk_deployment, _corrupt_identity])
def test_an_operator_reusing_its_key_on_a_second_archive_is_recorded_beside_an_unreadable_folder(root, junk):
    a = ov.init_identity(root, "dep-a", label="sam", ss58=BOB)
    junk(root)
    b = ov.init_identity(root, "dep-b", label="sam", ss58=BOB)
    assert ov.read_identity(root, "dep-b", b)["ss58"] == BOB
    assert ov.read_identity(root, "dep-a", a)["ss58"] == BOB


@pytest.mark.parametrize("junk", [_junk_deployment, _corrupt_identity])
def test_an_agent_is_still_recorded_beside_an_unreadable_folder(root, junk):
    junk(root)
    assert ov.is_disposable_agent(ov.read_identity(root, DEP, _agent(root)))


@pytest.mark.parametrize("junk", [_junk_deployment, _corrupt_identity])
def test_a_readable_agent_still_refuses_the_reuse_beside_an_unreadable_folder(root, junk):
    _agent(root)
    junk(root)
    with pytest.raises(ov.VaultError, match="holds this key as a disposable agent") as e:
        ov.init_identity(root, "dep-b", label="sam", ss58=ALICE)
    assert "unreadable vault folders skipped by this check" in str(e.value)
    assert ov.list_identities(root, "dep-b") == []


@pytest.mark.parametrize("junk", [_junk_deployment, _corrupt_identity])
def test_a_readable_operator_still_refuses_an_agent_beside_an_unreadable_folder(root, junk):
    ov.init_identity(root, "dep-a", label="sam", ss58=BOB)
    junk(root)
    with pytest.raises(ov.VaultError, match="already holds this key as operator"):
        ov.init_agent_identity(root, DEP, label="bot", ss58=BOB, set_by="provisioner")


def _unreadable(root, dep, name):
    path = os.path.join(ov.identity_dir(root, dep, name), ov.IDENTITY_NAME)
    os.chmod(path, 0)
    return path


needs_non_root = pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0,
                                    reason="root reads a mode-000 file")


@needs_non_root
def test_an_unreadable_operator_record_refuses_an_agent_for_its_key(root):
    a = ov.init_identity(root, "dep-a", label="sam", ss58=BOB)
    path = _unreadable(root, "dep-a", a)
    try:
        with pytest.raises(OSError):                                           # fails CLOSED: no agent for it
            ov.init_agent_identity(root, DEP, label="bot", ss58=BOB, set_by="provisioner")
    finally:
        os.chmod(path, 0o600)
    assert DEP not in ov.list_deployments(root) or ov.list_identities(root, DEP) == []


@needs_non_root
def test_an_unreadable_agent_record_refuses_another_seat_for_its_key(root):
    a = _agent(root)
    path = _unreadable(root, DEP, a)
    try:
        with pytest.raises(OSError):                                           # fails CLOSED: no gated twin
            ov.init_identity(root, "dep-b", label="sam", ss58=ALICE)
    finally:
        os.chmod(path, 0o600)
    assert ov.list_identities(root, "dep-b") == []
    with pytest.raises(ov.VaultError, match="holds this key as a disposable agent"):   # and once readable, refuses
        ov.init_identity(root, "dep-b", label="sam", ss58=ALICE)


def test_a_corrupt_record_sorted_before_an_agent_in_its_deployment_hides_nothing(root):
    a = _agent(root)                                                           # triage--5grwvaef
    d = ov.identity_dir(root, DEP, "aaa--5fhnew46")
    os.makedirs(d)
    with open(os.path.join(d, ov.IDENTITY_NAME), "w", encoding="utf-8") as f:
        f.write("{not json")
    assert ov.list_identities(root, DEP) == ["aaa--5fhnew46", a]
    with pytest.raises(ov.VaultError, match="holds this key as a disposable agent"):
        ov.init_identity(root, "dep-b", label="sam", ss58=ALICE)
