"""Local files mediate real LangChain dispatch, including the async path."""

import json

import pytest

pytest.importorskip("langchain_core")

from langchain_core.tools import tool

from tenuo import WarrantTemplate
from tenuo.langchain import TenuoTool
from tenuo.local_cli.files import publish, update_revocations
from tenuo.local_cli.warrants import encode_chain
from tenuo.local_cli.workspace import Workspace


@pytest.fixture
def local(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    data = {"version": 2, "ttl": "30m", "capabilities": {"refund": {"order_id": "A-1001", "amount_cents": "1..12000"}}}
    warrant = WarrantTemplate(data).mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    path = tmp_path / "agent.warrant"
    path.write_text(encode_chain([warrant]))
    return workspace, path, data


def test_a11_allowed_and_denied_arguments_never_reach_handler(local):
    workspace, path, _ = local
    calls = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append((order_id, amount_cents))
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    assert protected.invoke({"order_id": "A-1001", "amount_cents": 5000}) == "refunded"
    for args in ({"order_id": "OTHER", "amount_cents": 5000}, {"order_id": "A-1001", "amount_cents": 12001}):
        with pytest.raises(Exception):
            protected.invoke(args)
    assert calls == [("A-1001", 5000)]
    records = [json.loads(line) for line in (workspace.path / "receipts.jsonl").read_text().splitlines()]
    assert len(records) == 3 and all(record["receipt"] for record in records)


def test_a12_reload_revocation_missing_files_and_rollback_fail_closed(local):
    workspace, path, _ = local
    calls = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    args = {"order_id": "A-1001", "amount_cents": 5000}
    assert protected.invoke(args) == "refunded"
    old = (workspace.path / "revocations.srl").read_bytes()
    from tenuo.local_cli.warrants import load_chain

    update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [load_chain(path)[-1].id])
    with pytest.raises(Exception):
        protected.invoke(args)
    (workspace.path / "revocations.srl").write_bytes(old)
    with pytest.raises(Exception):
        protected.invoke(args)
    (workspace.path / "revocations.srl").unlink()
    with pytest.raises(FileNotFoundError):
        protected.invoke(args)
    assert calls == ["A-1001"]


def test_a13_gated_call_uses_the_sdk_approval_handler(local):
    from tenuo.approval import auto_approve

    workspace, path, data = local
    data["approvals"] = {"keys": [str(workspace.path / "keys/approver.pub")], "required": {"refund": "always"}}
    warrant = WarrantTemplate(data).mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    publish(path, (encode_chain([warrant]) + "\n").encode(), replace=True)
    calls = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return "refunded"

    args = {"order_id": "A-1001", "amount_cents": 6000}
    with pytest.raises(Exception):
        TenuoTool.local(refund, path=workspace.path, warrant=path).invoke(args)
    assert calls == []
    approved = TenuoTool.local(
        refund,
        path=workspace.path,
        warrant=path,
        approval_handler=auto_approve(approver_key=workspace.signing_key("approver")),
    )
    assert approved.invoke(args) == "refunded"
    assert calls == ["A-1001"]


def test_local_tool_refuses_authority_from_outside_the_workspace(local):
    workspace, path, _ = local

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        return "refunded"

    for override in ("bound_warrant", "trusted_roots", "warrant_chain"):
        with pytest.raises(ValueError):
            TenuoTool.local(refund, path=workspace.path, warrant=path, **{override: object()})


@pytest.mark.asyncio
async def test_async_local_tool_dispatch(local):
    workspace, path, _ = local
    calls = []

    @tool
    async def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    assert await protected.ainvoke({"order_id": "A-1001", "amount_cents": 5000}) == "refunded"
    with pytest.raises(Exception):
        await protected.ainvoke({"order_id": "OTHER", "amount_cents": 5000})
    assert calls == ["A-1001"]


def test_a14_langgraph_toolnode_uses_the_same_file_enforcement(local):
    pytest.importorskip("langgraph")
    from typing import TypedDict
    from langchain_core.messages import AIMessage
    from langgraph.graph import END, START, StateGraph
    from langgraph.prebuilt import ToolNode

    workspace, path, _ = local
    calls = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)

    class State(TypedDict):
        messages: list

    builder = StateGraph(State)
    builder.add_node("tools", ToolNode([protected], handle_tool_errors=True))
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    graph = builder.compile()
    for order in ("A-1001", "OTHER"):
        result = graph.invoke(
            {
                "messages": [
                    AIMessage(
                        content="",
                        tool_calls=[
                            {"name": "refund", "args": {"order_id": order, "amount_cents": 5000}, "id": "call-1"}
                        ],
                    )
                ]
            }
        )
        assert result["messages"][-1].status == ("success" if order == "A-1001" else "error")
    assert calls == ["A-1001"]


def test_receipts_from_one_tool_form_one_chain(local):
    from tenuo.cli import verify_receipt_chain
    from tenuo_core import verify_receipt

    workspace, path, _ = local

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    for amount in (1, 2, 3):
        protected.invoke({"order_id": "A-1001", "amount_cents": amount})
    with pytest.raises(Exception):
        protected.invoke({"order_id": "OTHER", "amount_cents": 1})
    log = workspace.path / "receipts.jsonl"
    payloads = [verify_receipt(json.loads(line)["receipt"]) for line in log.read_text().splitlines()]
    assert len(payloads) == 4
    assert sum(payload.prev_receipt_hash is None for payload in payloads) == 1
    agent = bytes(workspace.public_key("agent").to_bytes()).hex()
    assert verify_receipt_chain(str(log), authorizers=[agent])
