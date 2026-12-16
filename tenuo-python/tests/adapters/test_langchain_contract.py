"""Warrant-level (Tier 2) fail-closed contract for the LangChain adapter.

LangChain tools wrapped with ``guard_tools`` enforce against the warrant bound
in the current context (``mint_sync(Capability(...))`` in dev mode). This
contract asserts the warrant-level invariants and that the wrapped tool BODY
never runs on a denial (tracked via a module EXECUTED list):
  1. capability authorizes the tool -> body runs, result returned
  2. no warrant in context -> denied, body NOT run
  3. warrant authorizes a different tool -> denied, body NOT run
  4. constraint on the capability violated -> denied, body NOT run
"""

import pytest

pytest.importorskip("langchain_core")

from langchain_core.tools import tool  # noqa: E402

from tenuo import Capability, Pattern, SigningKey, configure, mint_sync  # noqa: E402
from tenuo.exceptions import ConstraintViolation, ToolNotAuthorized  # noqa: E402
from tenuo.langchain import guard_tools  # noqa: E402

DENIALS = (ToolNotAuthorized, ConstraintViolation)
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
def _setup():
    configure(issuer_key=SigningKey.generate(), dev_mode=True)
    EXECUTED.clear()
    yield
    EXECUTED.clear()


def test_authorized_capability_runs_body():
    tools = guard_tools([search])
    with mint_sync(Capability("search")):
        assert tools[0].invoke({"query": "test"}) == "results:test"
    assert EXECUTED == [("search", "test")]


def test_no_warrant_denies():
    tools = guard_tools([search])
    with pytest.raises(DENIALS):
        tools[0].invoke({"query": "test"})
    assert EXECUTED == [], "fail-open: body ran without a warrant in context"


def test_wrong_capability_denies():
    tools = guard_tools([search, read_file])
    with mint_sync(Capability("search")):  # authorizes search, not read_file
        with pytest.raises(DENIALS):
            tools[1].invoke({"path": "/data/x"})
    assert EXECUTED == [], "fail-open: read_file ran under a search-only warrant"


def test_constraint_violation_denies():
    tools = guard_tools([search])
    with mint_sync(Capability("search", query=Pattern("ok*"))):
        with pytest.raises(DENIALS):
            tools[0].invoke({"query": "nope"})
    assert EXECUTED == [], "fail-open: body ran on a constraint-violating arg"
