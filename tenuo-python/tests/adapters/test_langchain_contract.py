"""Warrant-level (Tier 2) fail-closed contract for the LangChain adapter.

LangChain tools wrapped with ``guard_tools`` enforce against the warrant bound
in the current context. This contract asserts the warrant-level invariants and
that the wrapped tool BODY never runs on a denial (tracked via a module
EXECUTED list):
  1. capability authorizes the tool -> body runs, result returned
  2. no warrant in context -> denied, body NOT run
  3. warrant authorizes a different tool -> denied, body NOT run
  4. constraint on the capability violated -> denied, body NOT run
  5. warrant from an untrusted issuer -> denied, body NOT run
  6. warrant presented with a mismatched holder key -> denied, body NOT run
"""

import pytest

pytest.importorskip("langchain_core")

from langchain_core.tools import tool  # noqa: E402

from tenuo import (  # noqa: E402
    Capability,
    Pattern,
    SigningKey,
    Warrant,
    configure,
    key_scope,
    mint_sync,
    warrant_scope,
)
from tenuo.config import reset_config  # noqa: E402
from tenuo.exceptions import (  # noqa: E402
    ConstraintViolation,
    SignatureInvalid,
    ToolNotAuthorized,
)
from tenuo.langchain import guard_tools  # noqa: E402

DENIALS = (ToolNotAuthorized, ConstraintViolation, SignatureInvalid)
EXECUTED: list = []


@tool
def search(query: str) -> str:
    """Search for information."""
    EXECUTED.append(("search", query))
    return f"results:{query}"


@tool
def read_file(path: str) -> str:
    """Read a file."""
    EXECUTED.append(("read_file", path))
    return f"contents:{path}"


@pytest.fixture(autouse=True)
def _reset():
    # Reset process-global config before AND after so no test inherits an
    # implicit trust root or a stale dev_mode from another test.
    reset_config()
    EXECUTED.clear()
    yield
    reset_config()
    EXECUTED.clear()


# ---- dev-mode warrant-in-context (mint_sync) ----

def test_authorized_capability_runs_body():
    configure(issuer_key=SigningKey.generate(), dev_mode=True)
    tools = guard_tools([search])
    with mint_sync(Capability("search")):
        assert tools[0].invoke({"query": "test"}) == "results:test"
    assert EXECUTED == [("search", "test")]


def test_no_warrant_denies():
    configure(issuer_key=SigningKey.generate(), dev_mode=True)
    tools = guard_tools([search])
    with pytest.raises(DENIALS):
        tools[0].invoke({"query": "test"})
    assert EXECUTED == [], "fail-open: body ran without a warrant in context"


def test_wrong_capability_denies():
    configure(issuer_key=SigningKey.generate(), dev_mode=True)
    tools = guard_tools([search, read_file])
    with mint_sync(Capability("search")):  # authorizes search, not read_file
        with pytest.raises(DENIALS):
            tools[1].invoke({"path": "/data/x"})
    assert EXECUTED == [], "fail-open: read_file ran under a search-only warrant"


def test_constraint_violation_denies():
    configure(issuer_key=SigningKey.generate(), dev_mode=True)
    tools = guard_tools([search])
    with mint_sync(Capability("search", query=Pattern("ok*"))):
        with pytest.raises(DENIALS):
            tools[0].invoke({"query": "nope"})
    assert EXECUTED == [], "fail-open: body ran on a constraint-violating arg"


# ---- explicit presented warrant (warrant_scope / key_scope) ----

def test_untrusted_issuer_denies():
    trusted = SigningKey.generate()
    configure(trusted_roots=[trusted.public_key], mode="enforce")

    untrusted = SigningKey.generate()
    agent = SigningKey.generate()
    warrant = (
        Warrant.mint_builder()
        .capability("search")
        .holder(agent.public_key)
        .ttl(300)
        .mint(untrusted)  # NOT a trusted root
    )
    tools = guard_tools([search])
    with warrant_scope(warrant), key_scope(agent):
        with pytest.raises(DENIALS):
            tools[0].invoke({"query": "test"})
    assert EXECUTED == [], "fail-open: body ran under an untrusted issuer"


def test_mismatched_holder_key_denies():
    issuer = SigningKey.generate()
    configure(trusted_roots=[issuer.public_key], mode="enforce")

    agent = SigningKey.generate()
    other = SigningKey.generate()
    warrant = (
        Warrant.mint_builder()
        .capability("search")
        .holder(agent.public_key)  # warrant is bound to `agent`
        .ttl(300)
        .mint(issuer)
    )
    tools = guard_tools([search])
    # Present the warrant but sign with a key that is NOT the holder.
    with warrant_scope(warrant), key_scope(other):
        with pytest.raises(DENIALS):
            tools[0].invoke({"query": "test"})
    assert EXECUTED == [], "fail-open: body ran with a mismatched holder key"
