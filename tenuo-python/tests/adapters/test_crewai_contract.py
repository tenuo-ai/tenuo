"""Fail-closed behavior contract for the CrewAI adapter (Tier 1, constraints).

CrewAI enforces through a ``before_tool_call`` hook that consults
``guard._authorize(tool, args)`` before the tool body runs. That authorize call
IS the gate: if it raises, the hook blocks execution. So this contract drives
``_authorize`` directly (as the existing adversarial suite does) and asserts the
same invariants as the other adapters' contracts:
  1. authorized call -> _authorize returns (allowed)
  2. constraint deny -> raises (hook will block the body)
  3. tool not allowed -> raises
  4. closed-world extra arg -> raises
  5. type mismatch -> raises (no silent allow)
"""

import pytest

pytest.importorskip("crewai")

from tenuo import Pattern, Range  # noqa: E402
from tenuo.crewai import (  # noqa: E402
    CrewAIConstraintViolation,
    GuardBuilder,
    ToolDenied,
    UnlistedArgument,
)

# Any of these denial types means the hook would block the tool body.
DENIALS = (ToolDenied, CrewAIConstraintViolation, UnlistedArgument)


def test_authorized_call_is_allowed():
    guard = GuardBuilder().allow("transfer", amount=Range(1, 100)).build()
    # Must not raise: an in-policy call is authorized.
    guard._authorize("transfer", {"amount": 50})


def test_constraint_violation_is_denied():
    guard = GuardBuilder().allow("transfer", amount=Range(1, 100)).build()
    with pytest.raises(DENIALS):
        guard._authorize("transfer", {"amount": 10_000})


def test_unauthorized_tool_is_denied():
    guard = GuardBuilder().allow("search", query=Pattern("ok*")).build()
    with pytest.raises(DENIALS):
        guard._authorize("transfer", {"amount": 5})


def test_closed_world_extra_arg_is_denied():
    guard = GuardBuilder().allow("transfer", amount=Range(1, 100)).build()
    with pytest.raises(DENIALS):
        guard._authorize("transfer", {"amount": 50, "admin_flag": "true"})


def test_type_mismatch_is_denied():
    guard = GuardBuilder().allow("transfer", amount=Range(1, 100)).build()
    with pytest.raises(DENIALS):
        guard._authorize("transfer", {"amount": "fifty"})
