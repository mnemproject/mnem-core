"""The two operator tools that list a book over the index sign the listing: an index may answer nobody else."""
import json
import time

import pytest

substrate = pytest.importorskip("substrateinterface")
from mnem_core import reqauth  # noqa: E402
from mnem_core.ops import read_correspondence as rc  # noqa: E402
from mnem_core.ops import register_join as rj  # noqa: E402

BOOK, WORDS = "11111111-1111-4111-8111-111111111111", "bottom drive obey lake curtain smoke basket hold race lonely fit walk"
KP = substrate.Keypair.create_from_mnemonic(WORDS, ss58_format=42)


def _reader(headers, book=BOOK) -> bool:
    """What the index's gate checks: a fresh token for this book, vouched for by the chain key."""
    if not headers:
        return False
    tok = reqauth.RequestToken(**json.loads(headers["X-Mnem-Token"]))
    dlg = reqauth.Delegation(**json.loads(headers["X-Mnem-Delegation"]))
    who = reqauth.verify_request(tok, dlg, now=int(time.time()), chain_verify=lambda address, message, signature: substrate.Keypair(
        ss58_address=address).verify(message, "0x" + signature.removeprefix("0x")))
    return who == KP.ss58_address and tok.book == book and tok.kuri == "list:list"


def test_A_JOINER_READS_THEIR_OWN_WHOAMI_FROM_A_CLOSED_INDEX(monkeypatch):
    seen = []

    def closed(url, headers=None):
        seen.append(url)
        return (200, {"entries": []}) if _reader(headers) else (403, {})
    monkeypatch.setattr(rj, "_http_json", closed)
    with pytest.raises(SystemExit, match="not projected"):              # let in; the leaf is simply not there
        rj._read_leaf("https://i.example", "https://m.example", BOOK, "/whoami.yobj", WORDS)
    assert seen == [f"https://i.example/books/{BOOK}/list?folder=/"]
    monkeypatch.setattr(rj, "_http_json", lambda url, headers=None: (403, {}))
    with pytest.raises(SystemExit, match="refused"):               # refused is not "not yet"
        rj._read_leaf("https://i.example", "https://m.example", BOOK, "/whoami.yobj", WORDS)


def test_REPLIES_ARE_LISTED_SIGNED_AND_A_REFUSAL_IS_SAID(monkeypatch, capsys, tmp_path):
    got = {"entries": [{"path": "/correspondence/x.yobj", "kuri": "k"}]}
    monkeypatch.setattr(rc, "_get_json", lambda url, headers=None: (200, got) if _reader(headers) else (403, {}))
    sign = rc.list_signer(WORDS, BOOK)
    assert rc._list_folder("https://i.example", BOOK, "/correspondence", sign) == got["entries"]
    one, two = sign(), sign()
    assert one["X-Mnem-Delegation"] == two["X-Mnem-Delegation"] and one["X-Mnem-Token"] != two["X-Mnem-Token"]
    with pytest.raises(rc.ListingRefused):
        rc._list_folder("https://i.example", BOOK, "/correspondence")
    # through main(): said once, and never as "no new replies"
    keyfile = tmp_path / "join-keys.json"
    keyfile.write_text(json.dumps({"enc_private_hex": "00" * 32, "sr25519_mnemonic": WORDS}))
    monkeypatch.setattr(rc, "_get_json", lambda url, headers=None: (403, {}))
    argv = ["--index", "https://i.example", "--principal-book", BOOK, "--keyfile", str(keyfile),
            "--cursor-file", str(tmp_path / "cur.json")]
    for more in ([], ["--request-uuid", "x"]):
        assert rc.main([*argv, *more]) == 1
        err = capsys.readouterr().err
        assert "refused" in err and "no new" not in err and "not answered" not in err


def test_A_REFUSED_WHOAMI_READ_NEVER_STOPS_A_REGISTRATION():
    """`_read_leaf` exits; the registration's read of the whoami must hold that, or the join stops after the chain step
    with nothing recorded."""
    import ast
    import inspect
    calls = []
    for node in ast.walk(ast.parse(inspect.getsource(rj))):
        if isinstance(node, ast.Try) and any(getattr(getattr(c, "func", None), "id", "") == "_read_leaf"
                                             for b in node.body for c in ast.walk(b)):
            calls.append({getattr(n, "id", "") for h in node.handlers for n in ast.walk(h.type)})
    assert calls and all({"Exception", "SystemExit"} <= c for c in calls)
