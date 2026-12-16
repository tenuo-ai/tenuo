"""Fail-closed behavior contract for the CrewAI adapter (Tier 1, constraints).

CrewAI's hook dispatcher swallows any exception a ``before_tool_call`` hook
raises and then runs the tool, so the adapter must convert a denial into a
``return False`` (block) rather than let it raise. The real risk is a
regression in THAT conversion. So this contract drives the registered hook
itself — ``guard.as_hook()`` — and asserts it returns ``False`` (block) on every
denial and ``None`` (allow) only when authorized:
  1. authorized call -> hook returns None (CrewAI will run the tool)
  2. constraint violation -> hook returns False (blocked)
  3. unlisted tool -> hook returns False
  4. closed-world extra arg -> hook returns False

NOTE: the scripted-``Crew.kickoff()`` boundary harness that
``test_crewai_fail_closed.py`` uses does not run under the installed
crewai 1.6.1 (it fails with "'list' object has no attribute 'rstrip'"), so the
hook's return value — which is exactly what makes CrewAI skip the tool — is the
reliable seam here.
"""

from types import SimpleNamespace

import pytest

pytest.importorskip("crewai")

from tenuo import Range  # noqa: E402
from tenuo.crewai import GuardBuilder, Pattern  # noqa: E402


def _ctx(tool_name, tool_input):
    # Minimal CrewAI ToolCallHookContext: the hook reads tool_name, tool_input,
    # tool (for defaults) and agent.role.
    return SimpleNamespace(
        tool_name=tool_name,
        tool_input=tool_input,
        tool=None,
        agent=SimpleNamespace(role="Researcher"),
    )


def test_authorized_call_hook_allows():
    hook = GuardBuilder().allow("transfer_funds", amount=Range(0, 100_000)).build().as_hook()
    assert hook(_ctx("transfer_funds", {"amount": 50_000})) is None


def test_constraint_violation_hook_blocks():
    hook = GuardBuilder().allow("transfer_funds", amount=Range(0, 100)).build().as_hook()
    # Denial must become a False (block), not an uncaught raise the dispatcher swallows.
    assert hook(_ctx("transfer_funds", {"amount": 50_000})) is False


def test_unlisted_tool_hook_blocks():
    hook = GuardBuilder().allow("search", query=Pattern("*")).build().as_hook()
    assert hook(_ctx("transfer_funds", {"amount": 50_000})) is False


def test_closed_world_extra_arg_hook_blocks():
    hook = GuardBuilder().allow("transfer_funds", amount=Range(0, 100_000)).build().as_hook()
    assert hook(_ctx("transfer_funds", {"amount": 50_000, "admin_flag": "true"})) is False


@pytest.mark.parametrize("bad_amount", ["fifty", [50_000], {"value": 50_000}, None])
def test_type_mismatch_hook_blocks(bad_amount):
    # A non-numeric amount must not satisfy a numeric Range: the hook must
    # return False (block), not pass the mistyped value through.
    hook = GuardBuilder().allow("transfer_funds", amount=Range(0, 100_000)).build().as_hook()
    assert hook(_ctx("transfer_funds", {"amount": bad_amount})) is False
