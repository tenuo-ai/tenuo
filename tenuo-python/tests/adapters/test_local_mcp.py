"""Exercise local MCP verification and real client/server stdio transport."""

import json
import os
import sys
import time

import pytest

pytest.importorskip("mcp")
pytest.importorskip("fastmcp")

from tenuo import SigningKey, WarrantTemplate
from tenuo.local_cli.files import publish, update_revocations
from tenuo.local_cli.warrants import encode_chain, load_chain
from tenuo.local_cli.workspace import Workspace
from tenuo.mcp import MCPVerifier, SecureMCPClient
from tenuo_core import sign_meta


@pytest.fixture
def local_mcp(tmp_path):
    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    document = {
        "version": 2,
        "ttl": "30m",
        "capabilities": {"refund": {"order_id": "A-1001", "amount_cents": "1..12000"}},
    }
    warrant = WarrantTemplate(document).mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    path = tmp_path / "agent.warrant"
    path.write_text(encode_chain([warrant]))
    return workspace, path, document


def test_server_needs_only_public_files_and_denies_missing_proof(local_mcp):
    workspace, path, _ = local_mcp
    chain, agent = load_chain(path), workspace.signing_key("agent")
    for private in workspace.path.glob("keys/*.key"):
        private.unlink()
    verifier = MCPVerifier.local(path=workspace.path)
    args = {"order_id": "A-1001", "amount_cents": 5000}
    meta = {"tenuo": sign_meta(chain, agent, "refund", json.dumps(args), int(time.time()))}
    assert verifier.verify("refund", args, meta=meta).allowed
    assert not verifier.verify("refund", args).allowed
    assert not verifier.verify("refund", dict(args, order_id="OTHER"), meta=meta).allowed
    (workspace.path / "trust/issuer.pub").unlink()
    assert not verifier.verify("refund", args, meta=meta).allowed


@pytest.mark.parametrize("value", [False, None, 0, ""])
def test_local_verifier_rejects_every_falsey_require_warrant(local_mcp, value):
    workspace, _, _ = local_mcp
    with pytest.raises(Exception):
        MCPVerifier.local(path=workspace.path, require_warrant=value)


@pytest.mark.parametrize("value", [False, None, 0, ""])
def test_local_client_requires_an_explicit_presentation_mode(local_mcp, value):
    workspace, path, _ = local_mcp
    with pytest.raises(Exception):
        SecureMCPClient.local(path=workspace.path, warrant=path, command="python", inject_warrant=value)


@pytest.mark.asyncio
async def test_a15_real_fastmcp_middleware_blocks_before_handler(local_mcp):
    from fastmcp import Client, FastMCP
    from tenuo.mcp import TenuoMiddleware
    workspace, path, _ = local_mcp
    chain, agent = load_chain(path), workspace.signing_key("agent")
    verifier = MCPVerifier.local(path=workspace.path)
    server = FastMCP("local-test", middleware=[TenuoMiddleware(verifier)])
    calls = []

    @server.tool()
    def refund(order_id: str, amount_cents: int) -> str:
        calls.append(order_id)
        return "refunded"

    async with Client(server) as client:
        for order in ("A-1001", "OTHER"):
            args = {"order_id": order, "amount_cents": 5000}
            meta = {"tenuo": sign_meta(chain, agent, "refund", json.dumps(args), int(time.time()))}
            result = await client.call_tool("refund", args, meta=meta, raise_on_error=False)
            assert result.is_error is (order != "A-1001")
        update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [chain[-1].id])
        args = {"order_id": "A-1001", "amount_cents": 5000}
        meta = {"tenuo": sign_meta(chain, agent, "refund", json.dumps(args), int(time.time()))}
        assert (await client.call_tool("refund", args, meta=meta, raise_on_error=False)).is_error
    assert calls == ["A-1001"]


@pytest.mark.asyncio
@pytest.mark.parametrize("delegated", [False, True])
async def test_a16_local_client_stdio_reaches_server_and_cannot_skip_enforcement(
    local_mcp, tmp_path, monkeypatch, delegated
):
    workspace, path, _ = local_mcp
    if delegated:
        warrant = load_chain(path)[0]
        child = (warrant.grant_builder().holder(workspace.public_key("agent"))
                 .capability("refund", **warrant.capabilities["refund"]).ttl(600)
                 .grant(workspace.signing_key("agent")))
        publish(path, (encode_chain([warrant, child]) + "\n").encode(), replace=True)
    # Local Runtime authority must remain independent of ambient configure().
    unrelated = SigningKey.generate().public_key
    monkeypatch.setattr("tenuo.config.resolve_trusted_roots", lambda *a, **kw: [unrelated])
    script = tmp_path / "server.py"
    marker = tmp_path / "effects.txt"
    script.write_text(
        "from pathlib import Path\nfrom fastmcp import FastMCP\n"
        "from tenuo.mcp import MCPVerifier, TenuoMiddleware\n"
        f"server = FastMCP('local-test', middleware=[TenuoMiddleware(MCPVerifier.local(path={str(workspace.path)!r}))])\n"
        "@server.tool()\ndef refund(order_id: str, amount_cents: int) -> str:\n"
        f"    with Path({str(marker)!r}).open('a') as out: out.write(order_id + '\\n')\n"
        "    return 'refunded'\nserver.run(show_banner=False)\n"
    )
    env = dict(os.environ)
    async with SecureMCPClient.local(
        path=workspace.path, warrant=path, command=sys.executable, args=[str(script)], env=env
    ) as client:
        args = {"order_id": "A-1001", "amount_cents": 6000}
        await client.call_tool("refund", args)
        with pytest.raises(Exception):
            await client.call_tool("refund", dict(args, order_id="OTHER"))
        with pytest.raises(Exception):
            await client.call_tool("refund", args, warrant_context=False)
        with pytest.raises(Exception):
            await client.call_tool("refund", args, inject_warrant=False)
        update_revocations(
            workspace.path / "revocations.srl", workspace.signing_key("issuer"), [load_chain(path)[-1].id]
        )
        with pytest.raises(Exception):
            await client.call_tool("refund", args)
    assert marker.read_text().splitlines() == ["A-1001"]


def test_local_client_always_presents_its_warrant(local_mcp):
    workspace, path, _ = local_mcp
    for injection in (False, "none"):
        with pytest.raises(ValueError):
            SecureMCPClient.local(path=workspace.path, warrant=path, command="x", inject_warrant=injection)


@pytest.mark.asyncio
async def test_a_client_call_that_is_held_or_revoked_leaves_a_receipt(local_mcp, tmp_path):
    import tenuo_core
    from tenuo.approval import ApprovalRequired
    from tenuo.exceptions import RevokedError

    workspace, path, document = local_mcp
    document["approvals"] = {
        "keys": [str(workspace.path / "keys" / "approver.pub")],
        "required": {"refund": {"unless": {"amount_cents": "1..5000"}}},
    }
    warrant = WarrantTemplate(document).mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    publish(path, (encode_chain([warrant]) + "\n").encode(), replace=True)
    script = tmp_path / "server.py"
    marker = tmp_path / "effects.txt"
    script.write_text(
        "from pathlib import Path\nfrom fastmcp import FastMCP\n"
        "from tenuo.mcp import MCPVerifier, TenuoMiddleware\n"
        f"server = FastMCP('local-test', middleware=[TenuoMiddleware(MCPVerifier.local(path={str(workspace.path)!r}))])\n"
        "@server.tool()\ndef refund(order_id: str, amount_cents: int) -> str:\n"
        f"    with Path({str(marker)!r}).open('a') as out: out.write(str(amount_cents) + '\\n')\n"
        "    return 'refunded'\nserver.run(show_banner=False)\n"
    )
    async with SecureMCPClient.local(
        path=workspace.path, warrant=path, command=sys.executable, args=[str(script)], env=dict(os.environ)
    ) as client:
        await client.call_tool("refund", {"order_id": "A-1001", "amount_cents": 500})
        # Gated, with no approvals and no approval handler: it does not reach the server.
        # A whole-number float is normalised before it is signed; the receipt must commit
        # to the same arguments as the approval request, or the two cannot be matched.
        with pytest.raises(ApprovalRequired) as held:
            await client.call_tool("refund", {"order_id": "A-1001", "amount_cents": 9000.0})
        update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [warrant.id])
        with pytest.raises(RevokedError):
            await client.call_tool("refund", {"order_id": "A-1001", "amount_cents": 500})
    assert marker.read_text().splitlines() == ["500"]
    # The server here holds no key, so every receipt in the file is the client's.
    lines = (workspace.path / "receipts.jsonl").read_text().splitlines()
    payloads = [tenuo_core.verify_receipt(json.loads(line)["receipt"]) for line in lines]
    assert [(p.outcome, p.decision_code) for p in payloads] == [
        ("allow", None),
        ("deny", "approval-required"),
        ("deny", "warrant-revoked"),
    ]
    committed, requested = payloads[1].request_hash, held.value.request.request_hash
    as_hex = lambda value: value if isinstance(value, str) else bytes(value).hex()  # noqa: E731
    assert as_hex(committed) == as_hex(requested)
