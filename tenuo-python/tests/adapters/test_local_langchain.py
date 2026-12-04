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


@pytest.mark.asyncio
async def test_ambient_observe_mode_does_not_let_denied_calls_through(local):
    from dataclasses import replace

    from tenuo.config import EnforcementMode, _config_context, get_config

    workspace, path, _ = local
    calls = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return "refunded"

    @tool
    async def arefund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        calls.append(order_id)
        return "refunded"

    arefund.name = "refund"
    outside = {"order_id": "OTHER", "amount_cents": 5000}
    token = _config_context.set(replace(get_config(), mode=EnforcementMode.OBSERVE, allow_passthrough=True))
    try:
        with pytest.raises(Exception):
            TenuoTool.local(refund, path=workspace.path, warrant=path).invoke(outside)
        with pytest.raises(Exception):
            await TenuoTool.local(arefund, path=workspace.path, warrant=path).ainvoke(outside)
        assert get_config().mode == EnforcementMode.OBSERVE, "the ambient setting is left as it was"
    finally:
        _config_context.reset(token)
    assert calls == []


def test_an_overlapping_call_cannot_roll_back_revocations(local):
    from tenuo.local_cli.runtime import LocalAuthority
    from tenuo.local_cli.warrants import load_chain

    workspace, path, _ = local
    authority = LocalAuthority(path=workspace.path, warrant=path)
    older = authority.snapshot()
    update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [load_chain(path)[-1].id])
    from tenuo.local_cli.files import read_revocation_list

    # The revoked warrant no longer loads, so read the newer list directly.
    older_srl, newer_srl = older.srl, read_revocation_list(workspace.path / "revocations.srl")
    assert newer_srl.version > older_srl.version
    runtime = authority._runtime_with(older)
    runtime.apply_revocation_list(newer_srl)
    assert authority._runtime_with(older).revocation_list.version == newer_srl.version


def test_only_written_receipts_are_acknowledged(local):
    from tenuo.local_cli.runtime import LocalAuthority

    workspace, path, _ = local
    authority = LocalAuthority(path=workspace.path, warrant=path)

    class Outbox:
        def __init__(self):
            self.pending, self.acknowledged = ["r1", "r2", "r3"], None

        def peek_receipts(self):
            return list(self.pending)

        def drain_receipts(self):
            return list(self.pending)

        def acknowledge_receipts(self, count):
            self.acknowledged = count

    class FailsOnSecond:
        def __init__(self):
            self.written = []

        def handle(self, receipt):
            if receipt == "r2":
                raise OSError("disk full")
            self.written.append(receipt)

    outbox, sink = Outbox(), FailsOnSecond()
    authority._sink = lambda: sink
    authority._persist(outbox)
    assert sink.written == ["r1"] and outbox.acknowledged == 1


def test_concurrent_calls_still_write_one_verifiable_chain(local):
    from concurrent.futures import ThreadPoolExecutor

    from tenuo.cli import verify_receipt_chain
    from tenuo_core import verify_receipt

    workspace, path, _ = local

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda n: protected.invoke({"order_id": "A-1001", "amount_cents": n + 1}), range(40)))
    assert results == ["refunded"] * 40
    log = workspace.path / "receipts.jsonl"
    payloads = [verify_receipt(json.loads(line)["receipt"]) for line in log.read_text().splitlines()]
    assert len(payloads) == 40
    assert sum(payload.prev_receipt_hash is None for payload in payloads) == 1
    agent = bytes(workspace.public_key("agent").to_bytes()).hex()
    assert verify_receipt_chain(str(log), authorizers=[agent])


def test_a_receipt_file_that_cannot_be_opened_does_not_stop_the_call(local, monkeypatch):
    from tenuo.local_cli.runtime import LocalAuthority

    workspace, path, _ = local

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        return "refunded"

    real, failing = LocalAuthority._sink, {"on": True}

    def sink(self):
        if failing["on"]:
            raise OSError("no space left on device")
        return real(self)

    monkeypatch.setattr(LocalAuthority, "_sink", sink)
    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    assert protected.invoke({"order_id": "A-1001", "amount_cents": 1}) == "refunded"
    log = workspace.path / "receipts.jsonl"
    assert not log.exists() or log.read_text() == ""
    failing["on"] = False
    assert protected.invoke({"order_id": "A-1001", "amount_cents": 2}) == "refunded"
    assert len(log.read_text().splitlines()) == 2, "the receipt that could not be written was retried"


def test_a_slow_receipt_write_does_not_hold_up_loading_the_workspace(local, monkeypatch):
    import threading

    from tenuo.local_cli.runtime import LocalAuthority
    from tenuo.receipts import FileReceiptSink

    workspace, path, _ = local

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        return "refunded"

    authority_holder = {}
    real_init = LocalAuthority.__init__

    def init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        authority_holder["authority"] = self

    monkeypatch.setattr(LocalAuthority, "__init__", init)
    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    authority = authority_holder["authority"]
    authority.defer_receipts = True
    assert protected.invoke({"order_id": "A-1001", "amount_cents": 1}) == "refunded"

    writing, release, real_handle = threading.Event(), threading.Event(), FileReceiptSink.handle

    def slow(self, receipt):
        writing.set()
        assert release.wait(10)
        return real_handle(self, receipt)

    monkeypatch.setattr(FileReceiptSink, "handle", slow)
    writer = threading.Thread(target=authority.flush)
    writer.start()
    try:
        assert writing.wait(10), "the write started"
        loaded = threading.Thread(target=authority.snapshot)
        loaded.start()
        loaded.join(5)
        assert not loaded.is_alive(), "loading the workspace did not wait for the receipt write"
    finally:
        release.set()
        writer.join(10)
    assert len((workspace.path / "receipts.jsonl").read_text().splitlines()) == 1


def _decisions(workspace):
    import tenuo_core

    lines = (workspace.path / "receipts.jsonl").read_text().splitlines()
    payloads = [tenuo_core.verify_receipt(json.loads(line)["receipt"]) for line in lines]
    return [(p.outcome, p.decision_code) for p in payloads]


def test_a_call_refused_because_the_warrant_was_revoked_leaves_a_receipt(local):
    from tenuo.cli import verify_receipt_chain
    from tenuo.exceptions import RevokedError
    from tenuo.local_cli.warrants import load_chain

    workspace, path, _ = local
    ran = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        ran.append(amount_cents)
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    args = {"order_id": "A-1001", "amount_cents": 500}
    assert protected.invoke(args) == "refunded"
    update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [load_chain(path)[-1].id])
    for _ in range(2):
        with pytest.raises(RevokedError):
            protected.invoke(args)
    assert ran == [500]
    assert _decisions(workspace) == [("allow", None), ("deny", "warrant-revoked"), ("deny", "warrant-revoked")]
    # The refusals link into the same chain as the call that ran.
    assert verify_receipt_chain(str(workspace.path / "receipts.jsonl")) is True


def test_a_call_held_for_approval_with_no_one_to_approve_leaves_a_receipt(local, tmp_path):
    from tenuo.approval import ApprovalRequired

    workspace, path, data = local
    data["approvals"] = {
        "keys": [str(workspace.path / "keys" / "approver.pub")],
        "required": {"refund": {"unless": {"amount_cents": "1..5000"}}},
    }
    warrant = WarrantTemplate(data).mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    path.write_text(encode_chain([warrant]))
    ran = []

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        ran.append(amount_cents)
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    assert protected.invoke({"order_id": "A-1001", "amount_cents": 500}) == "refunded"
    with pytest.raises(ApprovalRequired):
        protected.invoke({"order_id": "A-1001", "amount_cents": 9000})
    assert ran == [500]
    assert _decisions(workspace) == [("allow", None), ("deny", "approval-required")]


def test_the_audit_line_names_the_warrant_by_its_id(local, capsys):
    from tenuo.local_cli.warrants import load_chain

    workspace, path, _ = local

    @tool
    def refund(order_id: str, amount_cents: int) -> str:
        """Refund an order."""
        return "refunded"

    protected = TenuoTool.local(refund, path=workspace.path, warrant=path)
    capsys.readouterr()
    protected.invoke({"order_id": "A-1001", "amount_cents": 500})
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert [event["warrant_id"] for event in events if event.get("event_type") == "authorization_success"] == [
        str(load_chain(path)[-1].id)
    ]


def test_a_refusal_recorded_in_a_scope_is_written_when_that_scope_ends(local):
    from tenuo.local_cli.runtime import LocalAuthority

    workspace, path, _ = local
    authority = LocalAuthority(path=workspace.path, warrant=path)
    args = {"order_id": "A-1001", "amount_cents": 9000}
    with authority.scope("refund", args) as snapshot:
        # Another call reloaded a different trust set meanwhile, so the authority's
        # current runtime is no longer the one this scope bound.
        authority._runtime_for = ("another trust set",)
        authority.record_refusal(snapshot, "refund", args, "approval_required")
    assert _decisions(workspace) == [("deny", "approval-required")]
