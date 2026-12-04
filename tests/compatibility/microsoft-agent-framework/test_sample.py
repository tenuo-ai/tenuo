"""Exercise upstream middleware and real FunctionTools without a model client."""

import asyncio
import hashlib
import importlib.metadata
import importlib.util
import json
import os
from pathlib import Path

import pytest
from agent_framework import FunctionInvocationContext


@pytest.fixture(scope="module")
def sample():
    assert importlib.metadata.version("tenuo") == "0.3.10"
    assert importlib.metadata.version("agent-framework-core") == "1.26.0"
    assert importlib.metadata.version("agent-framework-foundry") == "1.16.2"
    path = Path(os.environ["TENUO_MAF_SAMPLE"])
    pin = json.loads(Path(__file__).with_name("upstream.json").read_text())
    assert hashlib.sha256(path.read_bytes()).hexdigest() == pin["sha256"]
    spec = importlib.util.spec_from_file_location("upstream_task_authority", path)
    module = importlib.util.module_from_spec(spec)
    # The sample calls load_dotenv at import. Do not read developer credentials.
    old = os.environ.get("PYTHON_DOTENV_DISABLED")
    os.environ["PYTHON_DOTENV_DISABLED"] = "1"
    try:
        spec.loader.exec_module(module)
    finally:
        if old is None:
            os.environ.pop("PYTHON_DOTENV_DISABLED", None)
        else:
            os.environ["PYTHON_DOTENV_DISABLED"] = old
    return module


@pytest.fixture(autouse=True)
def clear_refunds(sample):
    sample.refunds_issued.clear()


def invoke(sample, tool, arguments, *, parents=True):
    """Drive the middleware continuation with the real upstream tool body."""
    middleware = sample.TaskAuthorityMiddleware(
        sample.delegate_billing_warrant("INV-4471", 4000),
        sample.BILLING_KEY,
        parents=[sample.COORDINATOR_WARRANT] if parents else [],
    )
    context = FunctionInvocationContext(function=tool, arguments=arguments)
    calls = []

    async def call_next():
        calls.append(tool.name)
        context.result = await tool.invoke(context=context, skip_parsing=True)

    asyncio.run(middleware.process(context, call_next))
    return context.result, calls


def test_authorized_read(sample):
    result, calls = invoke(sample, sample.read_invoice, {"invoice_id": "INV-4471"})
    assert calls == ["read_invoice"]
    assert "Invoice INV-4471" in result


@pytest.mark.parametrize("as_model", [False, True])
def test_authorized_refund_executes_once(sample, as_model):
    args = {"invoice_id": "INV-4471", "amount_cents": 4000}
    result, calls = invoke(
        sample,
        sample.issue_refund,
        sample.issue_refund.input_model(**args) if as_model else args,
    )
    assert calls == ["issue_refund"]
    assert result == "Refunded 4000 cents on INV-4471."
    assert sample.refunds_issued == [args]


@pytest.mark.parametrize("as_model", [False, True])
@pytest.mark.parametrize(
    "invoice,amount,reason",
    [
        ("INV-5102", 4000, "invoice_id"),
        ("INV-4471", 4001, "amount_cents"),
        ("INV-4471", 0, "amount_cents"),
        ("INV-4471", -1, "amount_cents"),
    ],
)
def test_denied_refund_never_executes(sample, as_model, invoice, amount, reason):
    args = {"invoice_id": invoice, "amount_cents": amount}
    result, calls = invoke(
        sample,
        sample.issue_refund,
        sample.issue_refund.input_model(**args) if as_model else args,
    )
    assert result.startswith("Not authorized for this task: issue_refund")
    assert reason in result
    assert calls == [], "Denied middleware called the tool continuation"
    assert sample.refunds_issued == [], "Denied refund reached the real tool body"


def test_missing_parent_chain_denied(sample):
    result, calls = invoke(
        sample,
        sample.issue_refund,
        {"invoice_id": "INV-4471", "amount_cents": 4000},
        parents=False,
    )
    assert result.startswith("Not authorized for this task:")
    assert calls == []
    assert sample.refunds_issued == []


def test_authorization_exception_fails_closed(sample, monkeypatch):
    def broken_check(*args, **kwargs):
        raise RuntimeError("Injected authorization failure")

    monkeypatch.setattr(sample, "enforce_tool_call", broken_check)
    result, calls = invoke(
        sample, sample.issue_refund, {"invoice_id": "INV-4471", "amount_cents": 4000}
    )
    assert "RuntimeError" in result
    assert calls == []
    assert sample.refunds_issued == []
