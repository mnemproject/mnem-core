"""W1: the receiver side of push replication — accept an authenticated actant's commit-delta, content-
validate it, stage it, report the completeness gap; reachability orphan-GC. Reuses reqauth (the actant
gate) + replicate (the completeness walk)."""
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mnem_core.push import (PushAck, PushRejected, push_to_receivers, receive_push, split_delta,
                           sweep_orphans)
from mnem_core.reqauth import (AuthError, authorize_write, device_pub_hex, make_delegation,
                             new_device_key, sign_request)
from mnem_core.store import ContentStore, LocalDirBackend, blake3_kuri
from mnem_core.tree import LIST_YTYPE


def folder(items):
    """A folder yObj (LIST_YTYPE) referencing `items` = [(name, kuri, is_folder)] → (bytes, its kuri)."""
    yobj = {"ytype": LIST_YTYPE, "items": [
        {"yobj_name": n, "yobj_label": n, "ytype": LIST_YTYPE if f else "ydoc", "kuri": k, "size": 0}
        for (n, k, f) in items]}
    data = json.dumps(yobj, sort_keys=True).encode()
    return data, blake3_kuri(data)


def _store(tmp_path):
    return ContentStore(LocalDirBackend(tmp_path))


OK = lambda: None   # an authorize that passes


def test_complete_push_is_accepted_and_complete(tmp_path):
    store = _store(tmp_path)
    leaf = b"file bytes"; lk = blake3_kuri(leaf)
    root_data, rk = folder([("a.txt", lk, False)])
    ack = receive_push(store, rk, {rk: root_data, lk: leaf}, authorize=OK)
    assert ack.complete and ack.missing == []
    assert set(ack.stored) == {rk, lk}
    assert store.has(rk) and store.has(lk)


def test_unauthorized_push_stages_nothing(tmp_path):
    store = _store(tmp_path)
    root_data, rk = folder([])
    def deny(): raise PushRejected("not an actant")
    with pytest.raises(PushRejected):
        receive_push(store, rk, {rk: root_data}, authorize=deny)
    assert not store.has(rk)                       # authorize runs first → nothing staged


def test_content_address_mismatch_rejects_the_whole_push(tmp_path):
    store = _store(tmp_path)
    leaf = b"file bytes"; lk = blake3_kuri(leaf)
    root_data, rk = folder([("a.txt", lk, False)])
    with pytest.raises(PushRejected):
        receive_push(store, rk, {lk: b"TAMPERED", rk: root_data}, authorize=OK)
    assert not store.has(rk) and not store.has(lk)  # validated before staging → all-or-nothing


def test_incomplete_delta_reports_the_missing_kuri(tmp_path):
    store = _store(tmp_path)
    leaf = b"file bytes"; lk = blake3_kuri(leaf)
    root_data, rk = folder([("a.txt", lk, False)])
    ack = receive_push(store, rk, {rk: root_data}, authorize=OK)   # leaf NOT included, not in store
    assert not ack.complete and ack.missing == [lk]
    assert store.has(rk)                            # the folder staged; the leaf is the gap


def test_push_reports_missing_vtree(tmp_path):
    """§10: a pushed commit-delta whose vcs_commit.tree_kuri (its vtree) never arrived must be reported
    INCOMPLETE — the completeness walk follows the tree_kuri string edge, not just folder children.
    Without the hop the receiver ACKs complete while missing the whole snapshot (silent false-complete)."""
    from mnem_core.kilai_types import VCS_COMMIT_YTYPE
    store = _store(tmp_path)
    _vtree_data, tk = folder([("f.txt", blake3_kuri(b"snap"), False)])       # the vtree — NOT pushed
    commit = json.dumps({"ytype": VCS_COMMIT_YTYPE, "tree_kuri": tk, "parents": [], "generation": 1},
                        sort_keys=True).encode()
    ck = blake3_kuri(commit)
    root_data, rk = folder([("c_abc", ck, False)])
    ack = receive_push(store, rk, {rk: root_data, ck: commit}, authorize=OK)  # vtree omitted
    assert not ack.complete and tk in ack.missing    # the vtree gap is detected, not silently complete
    assert store.has(ck)                              # the commit leaf itself staged fine


def test_delta_completes_when_the_base_is_already_present(tmp_path):
    store = _store(tmp_path)
    leaf = b"file bytes"; lk = blake3_kuri(leaf)
    store.put(leaf)                                 # base already here (a prior commit)
    root_data, rk = folder([("a.txt", lk, False)])
    ack = receive_push(store, rk, {rk: root_data}, authorize=OK)   # push just the new folder
    assert ack.complete and ack.missing == []


def test_re_push_is_idempotent(tmp_path):
    store = _store(tmp_path)
    leaf = b"file bytes"; lk = blake3_kuri(leaf)
    root_data, rk = folder([("a.txt", lk, False)])
    receive_push(store, rk, {rk: root_data, lk: leaf}, authorize=OK)
    ack2 = receive_push(store, rk, {rk: root_data, lk: leaf}, authorize=OK)
    assert ack2.stored == [] and set(ack2.already) == {rk, lk}


def test_sweep_orphans_removes_unanchored_fragment_keeps_anchored(tmp_path):
    store = _store(tmp_path)
    # anchored content (root r2 → leaf l2)
    l2bytes = b"anchored leaf"; l2 = blake3_kuri(l2bytes)
    r2_data, r2 = folder([("x", l2, False)])
    store.put(l2bytes); store.put(r2_data)
    # a never-anchored pushed fragment (root rk → leaf lk)
    leaf = b"orphan leaf"; lk = blake3_kuri(leaf)
    root_data, rk = folder([("a.txt", lk, False)])
    receive_push(store, rk, {rk: root_data, lk: leaf}, authorize=OK)

    removed = sweep_orphans(store, [r2], candidates=[rk, lk])
    assert set(removed) == {rk, lk}
    assert not store.has(rk) and not store.has(lk)  # orphans swept
    assert store.has(r2) and store.has(l2)          # anchored content untouched
    assert sweep_orphans(store, [r2], candidates=[l2]) == []   # a reachable candidate is kept


def test_real_authorize_write_actant_gate(tmp_path):
    """The W1↔R3 reuse: the receiver runs reqauth.authorize_write — accept an actant, deny a non-actant."""
    NOW = 1_700_000_000
    sk = Ed25519PrivateKey.generate()
    address = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    chain_verify = lambda a, m, s: _ed_verify(a, m, s)
    dev = new_device_key()
    deleg = make_delegation(address, device_pub_hex(dev), NOW + 3600, lambda m: sk.sign(m).hex())

    store = _store(tmp_path)
    root_data, rk = folder([])
    tok = sign_request(dev, "BK", rk, NOW, "n1")

    def authorize_as(is_actant):
        return lambda: authorize_write(tok, deleg, chain_verify=chain_verify,
                                       is_actant=is_actant, now=NOW)

    ack = receive_push(store, rk, {rk: root_data}, authorize=authorize_as(lambda b, a: a == address))
    assert ack.complete
    with pytest.raises(AuthError):                  # a verified non-actant is denied
        receive_push(store, rk, {rk: root_data}, authorize=authorize_as(lambda b, a: False))


def test_split_delta_structure_vs_bulk(tmp_path):
    leaf = b"big leaf bytes"; lk = blake3_kuri(leaf)
    root_data, rk = folder([("a.txt", lk, False)])
    commit = b'{"ytype":"/ytypes/base/","root_kuri":"x"}'; ck = blake3_kuri(commit)
    structure, bulk = split_delta({rk: root_data, lk: leaf, ck: commit}, commit_kuri=ck)
    assert set(structure) == {rk, ck}        # folder yObj + commit → under the lock
    assert set(bulk) == {lk}                  # leaf → replicated outside the lock


def _ack(complete=True, missing=()):
    return PushAck(new_root="r", stored=[], already=[], missing=list(missing))


def test_push_attempt_until_n_stops_at_target():
    contacted = []
    def send(host, new_root, frag):
        contacted.append(host); return _ack(complete=True)
    res = push_to_receivers("r", {}, ["h1", "h2", "h3"], send=send, target=2)
    assert res.acked == ["h1", "h2"] and res.satisfied      # stopped at 2; h3 never contacted
    assert contacted == ["h1", "h2"]


def test_push_is_advisory_no_raise_on_shortfall():
    def send(host, new_root, frag):
        if host == "up":
            return _ack(complete=True)
        raise ConnectionError("down")
    res = push_to_receivers("r", {}, ["down", "up", "down2"], send=send, target=3)
    assert res.acked == ["up"] and not res.satisfied        # only 1 of 3 — but does NOT raise
    assert len(res.errors) == 2


def test_push_failover_and_incomplete_not_counted():
    def send(host, new_root, frag):
        if host == "incomplete":
            return _ack(complete=False, missing=["k"])       # accepted but not complete → not an ack
        if host == "good":
            return _ack(complete=True)
        raise TimeoutError()
    res = push_to_receivers("r", {}, ["dead", "incomplete", "good"], send=send, target=1)
    assert res.acked == ["good"]


def test_push_target_zero_contacts_nobody():
    """Solo / deep-archive bulk-skip: target 0 → no receiver contacted, trivially satisfied."""
    res = push_to_receivers("r", {b"x": b"y"} and {}, [], send=lambda *a: _ack(), target=0)
    assert res.acked == [] and res.satisfied


def _ed_verify(addr, msg, sig):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(addr)).verify(bytes.fromhex(sig), msg)
        return True
    except Exception:
        return False
