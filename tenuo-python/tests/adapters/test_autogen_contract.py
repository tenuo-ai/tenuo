"""Fail-closed behavior contract for the AutoGen adapter (Tier 1, constraints).

This is the uniform "expected behavior" contract we want every adapter to
satisfy. Its distinguishing assertion over the existing adapter tests is that it
checks the GUARDED TOOL BODY NEVER RUNS on a denial — not merely that an
exception is raised. A guard that raised *after* executing the side effect would
pass a raises-only test but is a fail-open bug; these tests would catch it.

Scope here is Tier 1 (GuardBuilder constraints, no warrant/PoP):
  1. authorized call  -> body executes, result returned
  2. constraint deny  -> raises, body NOT executed
  3. tool not allowed -> raises, body NOT executed
  4. closed-world     -> unlisted/extra arg denied, body NOT executed
  5. type mismatch    -> denied (no pass-through, no crash), body NOT executed

Warrant-level denials (missing/expired/forged/untrusted) and the
extension-missing hard-fail are Tier 2 / separate and tracked for a follow-up.
"""

import pytest

pytest.importorskip("autogen_core")

from tenuo import Pattern, Range  # noqa: E402
from tenuo.autogen import GuardBuilder  # noqa: E402
from tenuo.exceptions import (  # noqa: E402
    AuthorizationDenied,
    ConstraintViolation,
    ToolNotAuthorized,
)

# A denial-class exception is any of these; the body must not have run.
DENIALS = (ConstraintViolation, ToolNotAuthorized, AuthorizationDenied)

EXECUTED: list = []


def transfer(amount: int) -> str:
    """Side-effecting tool: records that its body actually ran."""
    EXECUTED.append(("transfer", amount))
    return f"sent:{amount}"


def search(query: str) -> str:
    EXECUTED.append(("search", query))
    return f"results:{query}"


@pytest.fixture(autouse=True)
def _clear():
    EXECUTED.clear()
    yield
    EXECUTED.clear()


def test_authorized_call_executes_body():
    guard = GuardBuilder().allow("transfer", amount=Range(0, 100)).build()
    guarded = guard.guard_tool(transfer, tool_name="transfer")
    assert guarded(amount=50) == "sent:50"
    assert EXECUTED == [("transfer", 50)]


def test_constraint_violation_does_not_execute_body():
    guard = GuardBuilder().allow("transfer", amount=Range(0, 100)).build()
    guarded = guard.guard_tool(transfer, tool_name="transfer")
    with pytest.raises(DENIALS):
        guarded(amount=10_000)
    assert EXECUTED == [], "fail-open: tool body ran despite a constraint denial"


def test_unauthorized_tool_does_not_execute_body():
    # Guard authorizes "search" only; guarding "transfer" must deny on call.
    guard = GuardBuilder().allow("search", query=Pattern("ok*")).build()
    guarded = guard.guard_tool(transfer, tool_name="transfer")
    with pytest.raises(DENIALS):
        guarded(amount=5)
    assert EXECUTED == [], "fail-open: unlisted tool body ran"


def test_closed_world_extra_arg_does_not_execute_body():
    guard = GuardBuilder().allow("search", query=Pattern("ok*")).build()
    guarded = guard.guard_tool(search, tool_name="search")
    with pytest.raises(DENIALS):
        guarded(query="ok", limit=5)  # 'limit' is not an allowed arg
    assert EXECUTED == [], "fail-open: body ran with an unlisted argument"


def test_type_mismatch_does_not_execute_body():
    guard = GuardBuilder().allow("transfer", amount=Range(0, 100)).build()
    guarded = guard.guard_tool(transfer, tool_name="transfer")
    with pytest.raises(DENIALS):
        guarded(amount="fifty")  # string where an int range is expected
    assert EXECUTED == [], "fail-open: body ran on a type-mismatched argument"
