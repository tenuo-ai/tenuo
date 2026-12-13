"""
``tenuo.mcp.gateway``: a verifying proxy in front of an unmodified MCP server.

Upstream and gateway run in process (FastMCP in-memory transport); calls carry
``_meta.tenuo`` signed by the holder, as ``SecureMCPClient`` and other Tenuo
clients send them.
"""

from __future__ import annotations

import json
import time

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client, Context, FastMCP  # noqa: E402
from tenuo_core import sign_meta  # noqa: E402

from tenuo import SigningKey, Warrant  # noqa: E402
from tenuo.cli import verify_receipt_chain  # noqa: E402
from tenuo.identity import HolderIdentity  # noqa: E402
from tenuo.mcp.gateway import create_gateway  # noqa: E402

from .._mcp_sdk_support import (  # noqa: E402
    FASTMCP_SERVER_AVAILABLE,
    FASTMCP_SERVER_SKIP_REASON,
)

pytestmark = pytest.mark.skipif(not FASTMCP_SERVER_AVAILABLE, reason=FASTMCP_SERVER_SKIP_REASON)


def _upstream() -> tuple[FastMCP, list[str]]:
    server = FastMCP("upstream")
    ran: list[str] = []

    @server.tool
    def echo(text: str) -> str:
        ran.append("echo")
        return f"echo: {text}"

    @server.tool
    def wipe() -> str:
        ran.append("wipe")
        return "wiped"

    return server, ran


def _meta(warrants, holder, tool, args):
    return {"tenuo": sign_meta(warrants, holder, tool, json.dumps(args), int(time.time()))}


async def _call(client, tool, args, meta):
    return await client.call_tool(tool, args, meta=meta, raise_on_error=False)


def _text(result) -> str:
    return result.content[0].text if result.content else ""


@pytest.mark.asyncio
async def test_forwards_warranted_calls_and_refuses_the_rest(tmp_path) -> None:
    root, agent = SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(root)
    upstream, ran = _upstream()
    receipts = tmp_path / "receipts.jsonl"
    gateway = create_gateway(
        upstream,
        trusted_roots=[root.public_key],
        identity=HolderIdentity.load_or_create(tmp_path / "gateway.key"),
        receipts=receipts,
    )

    async with Client(gateway) as client:
        assert {tool.name for tool in await client.list_tools()} == {"echo", "wipe"}

        allowed = await _call(client, "echo", {"text": "hi"}, _meta([warrant], agent, "echo", {"text": "hi"}))
        assert not allowed.is_error and _text(allowed) == "echo: hi"

        refused = await _call(client, "wipe", {}, _meta([warrant], agent, "wipe", {}))
        assert refused.is_error

        unsigned = await _call(client, "echo", {"text": "hi"}, None)
        assert unsigned.is_error

    assert ran == ["echo"], "refused calls must never reach the upstream"
    lines = receipts.read_text().splitlines()
    assert len(lines) == 2, "one receipt per decision over presented authority"
    assert verify_receipt_chain(str(receipts))


@pytest.mark.asyncio
async def test_untrusted_root_is_refused(tmp_path) -> None:
    root, other_root, agent = SigningKey.generate(), SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(other_root)
    upstream, ran = _upstream()
    gateway = create_gateway(upstream, trusted_roots=[root.public_key])

    async with Client(gateway) as client:
        result = await _call(client, "echo", {"text": "hi"}, _meta([warrant], agent, "echo", {"text": "hi"}))
    assert result.is_error
    assert ran == []


@pytest.mark.asyncio
async def test_attenuated_child_verifies_against_the_root(tmp_path) -> None:
    root, agent, worker = SigningKey.generate(), SigningKey.generate(), SigningKey.generate()
    parent = Warrant.mint_builder().holder(agent.public_key).capability("echo").capability("wipe").ttl(600).mint(root)
    builder = parent.attenuate_builder()
    builder.with_holder(worker.public_key)
    builder.inherit_all()
    builder.retain_tool("echo")
    builder.with_ttl(300)
    child = builder.delegate(agent)
    upstream, ran = _upstream()
    gateway = create_gateway(upstream, trusted_roots=[root.public_key])

    async with Client(gateway) as client:
        ok = await _call(client, "echo", {"text": "hi"}, _meta([parent, child], worker, "echo", {"text": "hi"}))
        narrowed = await _call(client, "wipe", {}, _meta([parent, child], worker, "wipe", {}))
    assert not ok.is_error
    assert narrowed.is_error, "the child dropped wipe, so the gateway must refuse it"
    assert ran == ["echo"]


def test_receipts_need_an_identity(tmp_path) -> None:
    upstream, _ = _upstream()
    with pytest.raises(ValueError):
        create_gateway(upstream, trusted_roots=[SigningKey.generate().public_key], receipts=tmp_path / "r.jsonl")


def _workspace(tmp_path):
    from tenuo import WarrantTemplate
    from tenuo.local_cli.workspace import Workspace

    workspace = Workspace(tmp_path / ".tenuo")
    workspace.initialize(dev=True)
    template = WarrantTemplate({"version": 2, "ttl": "30m", "capabilities": {"echo": {"text": "any"}}})
    warrant = template.mint(workspace.signing_key("issuer"), workspace.public_key("agent"))
    return workspace, warrant, workspace.signing_key("agent")


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="the local workspace needs POSIX file locking")
@pytest.mark.asyncio
async def test_home_reads_trust_and_revocations_from_the_workspace_on_every_call(tmp_path) -> None:
    from tenuo.local_cli.files import keygen, update_revocations

    workspace, warrant, agent = _workspace(tmp_path)
    keygen(workspace.path / "keys" / "gateway")
    upstream, ran = _upstream()
    gateway = create_gateway(upstream, home=workspace.path, key="gateway")

    async with Client(gateway) as client:
        args = {"text": "hi"}
        allowed = await _call(client, "echo", args, _meta([warrant], agent, "echo", args))
        assert not allowed.is_error and _text(allowed) == "echo: hi"
        assert (await _call(client, "wipe", {}, _meta([warrant], agent, "wipe", {}))).is_error

        other_root = SigningKey.generate()
        foreign = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(other_root)
        assert (await _call(client, "echo", args, _meta([foreign], agent, "echo", args))).is_error

        # Revoking in the workspace takes effect on the next call, with no restart.
        update_revocations(workspace.path / "revocations.srl", workspace.signing_key("issuer"), [warrant.id])
        assert (await _call(client, "echo", args, _meta([warrant], agent, "echo", args))).is_error

    assert ran == ["echo"]
    receipts = workspace.path / "receipts.jsonl"
    assert len(receipts.read_text().splitlines()) >= 2
    signer = bytes(workspace.public_key("gateway").to_bytes()).hex()
    assert verify_receipt_chain(str(receipts), authorizers=[signer])


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="the local workspace needs POSIX file locking")
def test_home_excludes_roots_identity_and_receipts(tmp_path) -> None:
    workspace, _, _ = _workspace(tmp_path)
    upstream, _ = _upstream()
    with pytest.raises(ValueError):
        create_gateway(upstream, home=workspace.path, trusted_roots=[SigningKey.generate().public_key])
    with pytest.raises(ValueError):
        create_gateway(upstream, home=workspace.path, receipts=tmp_path / "r.jsonl")
    with pytest.raises(ValueError):
        create_gateway(upstream, trusted_roots=[SigningKey.generate().public_key], key="gateway")
    with pytest.raises(ValueError):
        create_gateway(upstream)


def test_cli_gateway_needs_a_root_or_a_workspace(capsys) -> None:
    from tenuo.cli import main

    with pytest.raises(SystemExit) as done:
        main(["mcp", "gateway", "http://127.0.0.1:1/mcp"])
    assert done.value.code == 1 and "--home" in capsys.readouterr().out
    with pytest.raises(SystemExit) as done:
        main(["mcp", "gateway", "http://127.0.0.1:1/mcp", "--home", "--root", "00"])
    assert done.value.code == 1 and "drop --root" in capsys.readouterr().out
    for malformed in ("00", "zz", "AAAA"):
        with pytest.raises(SystemExit) as done:
            main(["mcp", "gateway", "http://127.0.0.1:1/mcp", "--root", malformed])
        assert done.value.code == 1 and "public key" in capsys.readouterr().out


def _upstream_recording_meta() -> tuple[FastMCP, list]:
    server = FastMCP("upstream")
    seen: list = []

    @server.tool
    def echo(text: str, ctx: Context) -> str:
        meta = ctx.request_context.meta
        seen.append(dict(meta) if isinstance(meta, dict) else {**meta.model_dump(), **(meta.model_extra or {})})
        return f"echo: {text}"

    return server, seen


@pytest.mark.asyncio
async def test_the_upstream_never_receives_the_callers_warrant_or_proof(tmp_path) -> None:
    root, agent = SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(root)
    for receipts in (None, tmp_path / "receipts.jsonl"):
        upstream, seen = _upstream_recording_meta()
        identity = HolderIdentity.load_or_create(tmp_path / "gateway.key") if receipts else None
        gateway = create_gateway(upstream, trusted_roots=[root.public_key], identity=identity, receipts=receipts)
        args = {"text": "hi"}
        meta = {**_meta([warrant], agent, "echo", args), "trace": "t-1"}
        async with Client(gateway) as client:
            assert not (await _call(client, "echo", args, meta)).is_error
        assert len(seen) == 1 and "tenuo" not in seen[0], "the warrant chain and proof stay at the gateway"
        assert seen[0].get("trace") == "t-1", "unrelated metadata is still forwarded"


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="the local workspace needs POSIX file locking")
@pytest.mark.asyncio
async def test_the_upstream_never_receives_them_in_workspace_mode_either(tmp_path) -> None:
    workspace, warrant, agent = _workspace(tmp_path)
    upstream, seen = _upstream_recording_meta()
    gateway = create_gateway(upstream, home=workspace.path)
    args = {"text": "hi"}
    meta = {**_meta([warrant], agent, "echo", args), "trace": "t-1"}
    async with Client(gateway) as client:
        assert not (await _call(client, "echo", args, meta)).is_error
    assert len(seen) == 1 and "tenuo" not in seen[0] and seen[0].get("trace") == "t-1"


@pytest.mark.asyncio
async def test_an_ambient_observe_mode_does_not_open_the_gateway(tmp_path) -> None:
    from dataclasses import replace

    from tenuo.config import EnforcementMode, _config_context, get_config

    root, agent, stranger = SigningKey.generate(), SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(root)
    upstream, ran = _upstream()
    gateway = create_gateway(upstream, trusted_roots=[root.public_key])
    token = _config_context.set(replace(get_config(), mode=EnforcementMode.OBSERVE, allow_passthrough=True))
    try:
        async with Client(gateway) as client:
            assert (await _call(client, "wipe", {}, _meta([warrant], agent, "wipe", {}))).is_error
            # A proof signed by a key that does not hold the warrant.
            assert (await _call(client, "echo", {"text": "hi"}, _meta([warrant], stranger, "echo", {"text": "hi"}))).is_error
            assert (await _call(client, "echo", {"text": "hi"}, None)).is_error
    finally:
        _config_context.reset(token)
    assert ran == []


@pytest.mark.asyncio
async def test_a_replayed_request_is_refused_only_when_asked(tmp_path) -> None:
    from tenuo.nonce import NonceStore

    root, agent = SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(root)
    args = {"text": "hi"}
    same = _meta([warrant], agent, "echo", args)
    for store, expected in ((None, ["echo", "echo"]), (NonceStore(), ["echo"])):
        upstream, ran = _upstream()
        gateway = create_gateway(upstream, trusted_roots=[root.public_key], nonce_store=store)
        async with Client(gateway) as client:
            assert not (await _call(client, "echo", args, same)).is_error
            assert (await _call(client, "echo", args, same)).is_error is (store is not None)
        assert ran == expected


@pytest.mark.asyncio
async def test_the_receipt_is_on_disk_before_the_upstream_runs(tmp_path) -> None:
    root, agent = SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(root)
    receipts = tmp_path / "receipts.jsonl"
    upstream = FastMCP("upstream")
    written_when_called: list[int] = []

    @upstream.tool
    def echo(text: str) -> str:
        written_when_called.append(len(receipts.read_text().splitlines()) if receipts.exists() else 0)
        return f"echo: {text}"

    gateway = create_gateway(
        upstream,
        trusted_roots=[root.public_key],
        identity=HolderIdentity.load_or_create(tmp_path / "gateway.key"),
        receipts=receipts,
    )
    args = {"text": "hi"}
    async with Client(gateway) as client:
        assert not (await _call(client, "echo", args, _meta([warrant], agent, "echo", args))).is_error
    assert written_when_called == [1], "the allow receipt is written before the call is forwarded"
    assert len(receipts.read_text().splitlines()) == 1, "and not written a second time afterwards"
    assert verify_receipt_chain(str(receipts))


@pytest.mark.asyncio
async def test_a_failed_receipt_write_does_not_stop_the_call_and_is_retried(tmp_path, monkeypatch) -> None:
    from tenuo.receipts import FileReceiptSink

    root, agent = SigningKey.generate(), SigningKey.generate()
    warrant = Warrant.mint_builder().holder(agent.public_key).capability("echo").ttl(600).mint(root)
    receipts = tmp_path / "receipts.jsonl"
    upstream, ran = _upstream()
    gateway = create_gateway(
        upstream,
        trusted_roots=[root.public_key],
        identity=HolderIdentity.load_or_create(tmp_path / "gateway.key"),
        receipts=receipts,
    )
    real, failing = FileReceiptSink.handle, {"on": True}

    def handle(self, receipt):
        if failing["on"]:
            raise OSError("disk full")
        return real(self, receipt)

    monkeypatch.setattr(FileReceiptSink, "handle", handle)
    async with Client(gateway) as client:
        first = {"text": "one"}
        assert not (await _call(client, "echo", first, _meta([warrant], agent, "echo", first))).is_error
        assert not receipts.exists() or receipts.read_text() == ""
        failing["on"] = False
        second = {"text": "two"}
        assert not (await _call(client, "echo", second, _meta([warrant], agent, "echo", second))).is_error
    assert ran == ["echo", "echo"]
    assert len(receipts.read_text().splitlines()) == 2, "the unwritten receipt was retried with the next call"
    assert verify_receipt_chain(str(receipts))


@pytest.mark.skipif(__import__("sys").platform == "win32", reason="the local workspace needs POSIX file locking")
@pytest.mark.asyncio
async def test_workspace_receipts_survive_a_trust_change_and_are_written_off_the_event_loop(tmp_path, monkeypatch) -> None:
    import threading

    from tenuo.local_cli.files import keygen, publish
    from tenuo.receipts import FileReceiptSink

    workspace, warrant, agent = _workspace(tmp_path)
    keygen(workspace.path / "keys" / "gateway")
    upstream, ran = _upstream()
    gateway = create_gateway(upstream, home=workspace.path, key="gateway")
    real, failing, writers = FileReceiptSink.handle, {"on": True}, []

    def handle(self, receipt):
        writers.append(threading.current_thread() is threading.main_thread())
        if failing["on"]:
            raise OSError("disk full")
        return real(self, receipt)

    monkeypatch.setattr(FileReceiptSink, "handle", handle)
    receipts = workspace.path / "receipts.jsonl"
    async with Client(gateway) as client:
        first = {"text": "one"}
        assert not (await _call(client, "echo", first, _meta([warrant], agent, "echo", first))).is_error
        assert not receipts.exists() or receipts.read_text() == ""
        # Trusting another issuer replaces the runtime; its unwritten receipt is still owed.
        _, extra_public, _ = keygen(tmp_path / "another-issuer")
        publish(workspace.path / "trust" / "another.pub", extra_public.read_bytes())
        failing["on"] = False
        second = {"text": "two"}
        assert not (await _call(client, "echo", second, _meta([warrant], agent, "echo", second))).is_error
    assert ran == ["echo", "echo"]
    assert len(receipts.read_text().splitlines()) == 2, "the receipt from before the trust change was written too"
    assert writers and not any(writers), "receipts are written on a worker thread, not the event loop"
