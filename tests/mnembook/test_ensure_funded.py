"""`CloudChain.ensure_funded` pays the shortfall of a balance it READ, and nothing when it could not read one."""
from types import SimpleNamespace as NS

import pytest

from mnem_core.mnembook.client import ChainError
from mnem_core.mnembook.cloud_chain import CloudChain


def _chain(answer):
    paid = []

    def query(*_a):
        if isinstance(answer, Exception):
            raise answer
        return NS(value=answer)
    client = NS(_client=NS(query=query),
                transfer=lambda dest, value, signer: paid.append(value) or NS(extrinsic_hash="0x1", block_number=1))
    return CloudChain(client), paid


@pytest.mark.parametrize("free, sent", [(0, [100]), (40, [60]), (100, []), (900, [])])
def test_the_shortfall_of_a_read_balance_is_paid(free, sent):
    chain, paid = _chain({"data": {"free": free}})
    assert chain.ensure_funded("5A", 100, signer="s").skipped is (not sent)
    assert paid == sent


@pytest.mark.parametrize("answer", [ConnectionError("no node"), None, {}, {"data": None}, {"data": {"free": None}}])
def test_a_balance_that_cannot_be_read_pays_nothing(answer):
    chain, paid = _chain(answer)
    with pytest.raises(ChainError, match="nothing was sent"):
        chain.ensure_funded("5A", 100, signer="s")
    assert paid == []
