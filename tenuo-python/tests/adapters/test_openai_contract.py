"""Fail-closed behavior contract for the OpenAI adapter (Tier 1, constraints).

The OpenAI adapter wraps a client: ``guard(client, allow_tools=..., constraints=
...)`` intercepts the tool calls the model returns and enforces them. With
``on_denial="raise"`` a disallowed or constraint-violating tool call raises
rather than surfacing — i.e. the tool call never reaches the caller for
execution. This contract asserts the same invariants as the other adapters:
  1. authorized tool call -> surfaced to the caller
  2. tool not in allowlist -> raises (not surfaced)
  3. constraint satisfied -> surfaced
  4. constraint violated -> raises (not surfaced)
"""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

pytest.importorskip("openai")

from tenuo import Pattern  # noqa: E402
from tenuo.exceptions import ConstraintViolation  # noqa: E402
from tenuo.openai import ToolDenied, guard  # noqa: E402

# OpenAI adapter may raise its own constraint type or the shared one.
try:
    from tenuo.openai import OpenAIConstraintViolation  # noqa: E402
    DENIALS = (ToolDenied, OpenAIConstraintViolation, ConstraintViolation)
except ImportError:
    DENIALS = (ToolDenied, ConstraintViolation)


def _response(tool_calls):
    """Minimal OpenAI-shaped chat completion with tool calls (attr access)."""
    tcs = [
        SimpleNamespace(
            id=f"call_{i}", type="function",
            function=SimpleNamespace(name=n, arguments=json.dumps(a)),
        )
        for i, (n, a) in enumerate(tool_calls)
    ]
    message = SimpleNamespace(role="assistant", content=None, tool_calls=tcs or None)
    choice = SimpleNamespace(index=0, message=message, finish_reason="tool_calls")
    return SimpleNamespace(id="resp_123", model="gpt-4o", choices=[choice], usage=None)


def _make_mock_client(response):
    client = Mock()
    client.chat.completions.create.return_value = response
    return client


def _guarded(tool, args, **guard_kw):
    client = _make_mock_client(_response([(tool, args)]))
    return guard(client, on_denial="raise", **guard_kw)


def _names(result):
    return [tc.function.name for tc in result.choices[0].message.tool_calls]


def test_authorized_tool_call_is_surfaced():
    c = _guarded("search", {"query": "python"}, allow_tools=["search"])
    result = c.chat.completions.create(model="gpt-4o", messages=[])
    assert _names(result) == ["search"]


def test_tool_not_in_allowlist_raises():
    c = _guarded("send_email", {"to": "x@example.com"}, allow_tools=["search"])
    with pytest.raises(DENIALS):
        c.chat.completions.create(model="gpt-4o", messages=[])


def test_constraint_satisfied_is_surfaced():
    c = _guarded(
        "search", {"query": "ok-1"},
        allow_tools=["search"], constraints={"search": {"query": Pattern("ok*")}},
    )
    result = c.chat.completions.create(model="gpt-4o", messages=[])
    assert _names(result) == ["search"]


def test_constraint_violation_raises():
    c = _guarded(
        "search", {"query": "BAD"},
        allow_tools=["search"], constraints={"search": {"query": Pattern("ok*")}},
    )
    with pytest.raises(DENIALS):
        c.chat.completions.create(model="gpt-4o", messages=[])


def test_closed_world_extra_arg_not_surfaced():
    # 'extra' is not a listed constraint arg -> closed-world denial at the boundary.
    c = _guarded(
        "search", {"query": "ok-1", "extra": "x"},
        allow_tools=["search"], constraints={"search": {"query": Pattern("ok*")}},
    )
    with pytest.raises(DENIALS):
        c.chat.completions.create(model="gpt-4o", messages=[])


def test_type_mismatch_not_surfaced():
    # query is an int where a string pattern is expected -> type-mismatch denial.
    c = _guarded(
        "search", {"query": 123},
        allow_tools=["search"], constraints={"search": {"query": Pattern("ok*")}},
    )
    with pytest.raises(DENIALS):
        c.chat.completions.create(model="gpt-4o", messages=[])
