"""The @guard denial message is readable and does not repeat itself.

It names the failed argument and the received value once, gives the reason
once (in the hint), and never prints a placeholder for the constraint.
"""

import pytest

from tenuo import Capability, Exact, Range, SigningKey, configure, guard, mint_sync
from tenuo.exceptions import AuthorizationDenied, ConstraintResult


@pytest.fixture
def refund():
    configure(issuer_key=SigningKey.generate(), dev_mode=True, audit_log=False)

    @guard(tool="refund")
    def refund(customer: str, amount: int) -> str:
        return f"Refunded ${amount} to {customer}"

    return refund


def test_constraint_denial_message(refund):
    task = Capability("refund", customer=Exact("cus_4821"), amount=Range(min=1, max=50))
    with mint_sync(task, ttl=60):
        with pytest.raises(AuthorizationDenied) as exc:
            refund("cus_4821", 500)

    text = str(exc.value)
    assert "<see warrant>" not in text
    assert "Expected:" not in text
    assert "❌ amount:" in text
    assert "Received: 500" in text
    # The reason appears once, in the hint, as a sentence before the link.
    assert text.count("not satisfied") == 1
    assert "Constraint 'amount' not satisfied: value is above the allowed maximum. Debug at: https://tenuo.ai/explorer/" in text
    # The structured details still carry the reason for logs and APIs.
    details = exc.value.to_dict()["details"]["constraints"]
    assert details[0]["name"] == "amount"
    assert "not satisfied" in details[0]["explanation"]


def test_expected_line_shown_when_constraint_is_known():
    denied = AuthorizationDenied(
        tool="read_file",
        constraint_results=[
            ConstraintResult(name="path", passed=False, constraint_repr="Pattern('/data/*')", value="/etc/passwd"),
        ],
    )
    assert "Expected: Pattern('/data/*')" in str(denied)


def test_constraint_result_str_without_explanation():
    result = ConstraintResult(name="amount", passed=False, constraint_repr=None, value=500)
    assert str(result) == "❌ amount: not satisfied"
