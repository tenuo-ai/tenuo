"""A tool's default for an optional argument is checked like a value the caller sent.

The warrant lets ``export`` leave out ``limit`` and holds it to 1..200 when it
is sent. A tool whose own default is outside that range must not run when the
call leaves ``limit`` out.
"""

import asyncio
import base64
import io
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

pytest.importorskip("tenuo_core")

from tenuo import Authorizer, Exact, Range, SigningKey, Warrant, Wildcard  # noqa: E402
from tenuo._defaults import COMPUTED, callable_defaults, schema_defaults  # noqa: E402
from tenuo._enforcement import enforce_tool_call, verify_inbound_call  # noqa: E402

TOO_MANY = 1_000_000


@pytest.fixture
def keys():
    return SigningKey.generate(), SigningKey.generate()


@pytest.fixture(autouse=True)
def _no_shared_configuration():
    from tenuo.config import reset_config

    yield
    reset_config()


def _warrant(keys, **extra):
    root, holder = keys
    capability = {"table": Exact("orders"), "limit": Range(1, 200), "_optional": ["limit"], **extra}
    return Warrant.mint_builder().capability("export", **capability).holder(holder.public_key).ttl(600).mint(root)


def _proof(warrant, key, arguments, tool="export"):
    return bytes(warrant.sign(key, tool, arguments, int(time.time())))


# --------------------------------------------------------------------------- reading defaults


def test_defaults_are_read_from_a_function():
    def export(table, limit=50, *, cursor=None, tags=("a", "b"), sink=object(), **rest):
        return table

    found = callable_defaults(export, {"table"})
    assert found == {"limit": 50, "cursor": None, "tags": ["a", "b"], "sink": COMPUTED}
    assert "limit" not in callable_defaults(export, {"table", "limit"})
    assert "limit" not in callable_defaults(export, (), positional=2), "passed by position"
    assert "sink" not in callable_defaults(export, (), skip=("sink",))
    assert callable_defaults(len, ()) == {}, "a builtin without a readable signature has none"


def test_defaults_are_read_from_a_schema():
    schema = {
        "properties": {
            "table": {"type": "string"},
            "limit": {"type": "integer", "default": 50},
            "cursor": {"default": None},
            "page": {"type": "integer"},
        }
    }
    assert schema_defaults(schema, {"table"}) == {"limit": 50, "cursor": None}
    assert schema_defaults(schema, {"table", "limit"}) == {"cursor": None}
    assert schema_defaults(None, ()) == {}

    def export(table, limit=50, page=1, ctx=None):
        return table

    # A default the function has but the schema does not show is computed at call time.
    assert schema_defaults(schema, {"table"}, fn=export)["page"] is COMPUTED
    assert "ctx" not in schema_defaults(schema, {"table"}, fn=export), "not an argument of the tool"


# --------------------------------------------------------------------------- the shared check


def _check(mode, keys, warrant, arguments, defaults, tool="export"):
    root, holder = keys
    if mode == "sign":
        return enforce_tool_call(tool, arguments, warrant.bind(holder), trusted_roots=[root.public_key], defaults=defaults)
    return verify_inbound_call(
        tool_name=tool,
        tool_args=arguments,
        warrant=warrant,
        pop_signature=_proof(warrant, holder, arguments, tool),
        authorizer=Authorizer(trusted_roots=[root.public_key]),
        defaults=defaults,
    )


@pytest.mark.parametrize("mode", ["sign", "verify"])
def test_a_default_outside_the_constraint_is_refused(mode, keys):
    warrant = _warrant(keys)
    sent = {"table": "orders"}

    refused = _check(mode, keys, warrant, sent, {"limit": TOO_MANY})
    assert not refused.allowed
    assert refused.constraint_violated == "limit"
    assert "left out 'limit'" in refused.denial_reason and str(TOO_MANY) in refused.denial_reason

    assert _check(mode, keys, warrant, sent, {"limit": 50}).allowed
    assert _check(mode, keys, warrant, {"table": "orders", "limit": 5}, {}).allowed
    # The default does not apply to a call that sends the argument.
    assert _check(mode, keys, warrant, {"table": "orders", "limit": 5}, {"limit": TOO_MANY}).allowed
    assert not _check(mode, keys, warrant, {"table": "orders", "limit": 500}, {"limit": 50}).allowed


@pytest.mark.parametrize("mode", ["sign", "verify"])
def test_only_optional_arguments_with_a_value_are_affected(mode, keys):
    warrant = _warrant(keys)
    sent = {"table": "orders"}
    # None is not a value: the argument stays left out, which the warrant allows.
    assert _check(mode, keys, warrant, sent, {"limit": None}).allowed
    # The caller cannot set an argument the warrant does not name, so its default is the tool's business.
    assert _check(mode, keys, warrant, sent, {"verbose": True, "limit": 50}).allowed
    # A required argument stays required, whatever the tool would fill in.
    assert not _check(mode, keys, warrant, {}, {"table": "orders", "limit": 50}).allowed


@pytest.mark.parametrize("mode", ["sign", "verify"])
def test_a_default_computed_at_call_time_needs_a_sent_value(mode, keys):
    warrant = _warrant(keys)
    refused = _check(mode, keys, warrant, {"table": "orders"}, {"limit": COMPUTED})
    assert not refused.allowed
    assert refused.constraint_violated == "limit"
    assert "Send a value" in refused.denial_reason
    assert _check(mode, keys, warrant, {"table": "orders", "limit": 5}, {"limit": COMPUTED}).allowed
    assert _check(mode, keys, warrant, {"table": "orders"}, {"verbose": COMPUTED}).allowed


def test_a_default_inside_an_approval_exemption_does_not_skip_the_approval(keys):
    root, holder = keys
    approver = SigningKey.generate()
    warrant = (
        Warrant.mint_builder()
        .capability("pay", amount=Range(0, 5000), _optional=["amount"])
        .approval_gates({"pay": {"amount": {"exempt": Range(0, 1000)}}})
        .required_approvers([approver.public_key])
        .holder(holder.public_key)
        .ttl(600)
        .mint(root)
    )
    held = verify_inbound_call(
        tool_name="pay",
        tool_args={},
        warrant=warrant,
        pop_signature=_proof(warrant, holder, {}, "pay"),
        authorizer=Authorizer(trusted_roots=[root.public_key]),
        defaults={"amount": 500},
    )
    assert not held.allowed
    assert held.error_type == "approval_required"


# --------------------------------------------------------------------------- adapters


def _outcomes(run) -> Dict[str, Any]:
    """Run the three calls every adapter must agree on."""
    return {
        "default outside, left out": run(TOO_MANY, {"table": "orders"}),
        "default inside, left out": run(50, {"table": "orders"}),
        "default outside, value sent": run(TOO_MANY, {"table": "orders", "limit": 5}),
    }


EXPECTED = {
    "default outside, left out": ("refused", []),
    "default inside, left out": ("ran", [("orders", 50)]),
    "default outside, value sent": ("ran", [("orders", 5)]),
}


def test_autogen_checks_the_function_default(keys):
    from tenuo.autogen import guard_tool
    from tenuo.exceptions import AuthorizationDenied

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        ran: List[Any] = []

        def export(table: str, limit: int = default) -> str:
            ran.append((table, limit))
            return "ok"

        from tenuo import configure

        configure(issuer_key=root, trusted_roots=[root.public_key])
        guarded = guard_tool(export, warrant.bind(holder), tool_name="export")
        try:
            guarded(**arguments)
        except AuthorizationDenied:
            return "refused", ran
        return "ran", ran

    assert _outcomes(run) == EXPECTED


def test_a2a_checks_the_skill_default(keys):
    pytest.importorskip("starlette")
    import httpx

    from tenuo.a2a import A2AServer

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        ran: List[Any] = []
        server = A2AServer(
            name="agent",
            url="https://agent.example.com",
            public_key=SigningKey.generate().public_key,
            trusted_issuers=[root.public_key],
            audit_log=io.StringIO(),
            require_audience=False,
        )

        @server.skill("export")
        async def export(table: str, limit: int = default):
            ran.append((table, limit))
            return "ok"

        async def send():
            transport = httpx.ASGITransport(app=server.app)
            async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
                response = await client.post(
                    "/a2a",
                    json={
                        "jsonrpc": "2.0",
                        "method": "task/send",
                        "params": {"task": {"skill": "export", "arguments": arguments}},
                        "id": 1,
                    },
                    headers={
                        "X-Tenuo-Warrant": warrant.to_base64(),
                        "X-Tenuo-PoP": base64.urlsafe_b64encode(_proof(warrant, holder, arguments)).decode(),
                    },
                )
            return response.json()

        reply = asyncio.run(send())
        return ("refused" if "error" in reply else "ran"), ran

    assert _outcomes(run) == EXPECTED


def test_fastmcp_checks_the_schema_default(keys):
    fastmcp = pytest.importorskip("fastmcp")
    from fastmcp.exceptions import ToolError

    from tenuo.mcp import MCPVerifier, TenuoMiddleware

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        ran: List[Any] = []
        verifier = MCPVerifier(authorizer=Authorizer(trusted_roots=[root.public_key]), control_plane=False)
        server = fastmcp.FastMCP("exports", middleware=[TenuoMiddleware(verifier)])

        @server.tool()
        def export(table: str, limit: int = default) -> str:
            ran.append((table, limit))
            return "ok"

        carrier = {
            "warrant": warrant.to_base64(),
            "signature": base64.b64encode(_proof(warrant, holder, arguments)).decode(),
        }

        async def call():
            async with fastmcp.Client(server) as client:
                await client.call_tool("export", {**arguments, "_tenuo": carrier})

        try:
            asyncio.run(call())
        except ToolError:
            return "refused", ran
        return "ran", ran

    assert _outcomes(run) == EXPECTED


def test_fastmcp_refuses_a_default_it_cannot_read(keys):
    fastmcp = pytest.importorskip("fastmcp")
    pydantic = pytest.importorskip("pydantic")
    from fastmcp.exceptions import ToolError

    from tenuo.mcp import MCPVerifier, TenuoMiddleware

    root, holder = keys
    warrant = _warrant(keys)
    ran: List[Any] = []
    verifier = MCPVerifier(authorizer=Authorizer(trusted_roots=[root.public_key]), control_plane=False)
    server = fastmcp.FastMCP("exports", middleware=[TenuoMiddleware(verifier)])

    @server.tool()
    def export(table: str, limit: int = pydantic.Field(default_factory=lambda: TOO_MANY)) -> str:
        ran.append((table, limit))
        return "ok"

    async def call(arguments):
        carrier = {
            "warrant": warrant.to_base64(),
            "signature": base64.b64encode(_proof(warrant, holder, arguments)).decode(),
        }
        async with fastmcp.Client(server) as client:
            await client.call_tool("export", {**arguments, "_tenuo": carrier})

    with pytest.raises(ToolError, match="Send a value"):
        asyncio.run(call({"table": "orders"}))
    assert ran == []
    asyncio.run(call({"table": "orders", "limit": 5}))
    assert ran == [("orders", 5)]


def test_fastapi_checks_the_query_default(keys):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from tenuo.fastapi import SecurityContext, TenuoGuard, configure_tenuo

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        ran: List[Any] = []
        app = FastAPI()
        configure_tenuo(app, trusted_issuers=[root.public_key])

        @app.get("/export")
        def export(table: str, limit: int = default, ctx: SecurityContext = Depends(TenuoGuard("export"))):
            ran.append((table, limit))
            return {}

        response = TestClient(app).get(
            "/export",
            params=arguments,
            headers={
                "X-Tenuo-Warrant": warrant.to_base64(),
                "X-Tenuo-PoP": base64.b64encode(_proof(warrant, holder, arguments)).decode(),
            },
        )
        return ("ran" if response.status_code == 200 else "refused"), ran

    assert _outcomes(run) == EXPECTED


def test_temporal_checks_the_activity_default(keys):
    pytest.importorskip("temporalio")
    from temporalio.exceptions import ApplicationError

    from tenuo.temporal._config import TenuoPluginConfig
    from tenuo.temporal._constants import TENUO_POP_HEADER
    from tenuo.temporal._headers import tenuo_headers
    from tenuo.temporal._interceptors import TenuoWorkerInterceptor
    from tenuo.temporal._resolvers import EnvKeyResolver

    root, holder = keys
    warrant = _warrant(keys)

    class Payload:
        def __init__(self, data):
            self.data = data

    def run(default, arguments):
        ran: List[Any] = []

        def export(table: str, limit: int = default) -> str:
            ran.append((table, limit))
            return "ok"

        positional = tuple(arguments.values())
        headers = {
            name: value if isinstance(value, bytes) else str(value).encode()
            for name, value in tenuo_headers(warrant, "agent").items()
            if name.startswith("x-tenuo-")
        }
        headers[TENUO_POP_HEADER] = base64.b64encode(_proof(warrant, holder, arguments))
        info = MagicMock(
            activity_type="export", activity_id="1", workflow_id="wf", workflow_run_id="run",
            workflow_type="W", task_queue="q", attempt=1, is_local=False,
        )
        call = MagicMock(fn=export, args=positional, headers={k: Payload(v) for k, v in headers.items()})

        async def dispatch(_input):
            return export(*positional)

        interceptor = TenuoWorkerInterceptor(
            TenuoPluginConfig(key_resolver=EnvKeyResolver(), trusted_roots=[root.public_key])
        ).intercept_activity(MagicMock(execute_activity=AsyncMock(side_effect=dispatch), init=MagicMock()))
        loop = asyncio.new_event_loop()
        try:
            with patch("temporalio.activity.info", return_value=info):
                loop.run_until_complete(interceptor.execute_activity(call))
        except ApplicationError:
            return "refused", ran
        finally:
            loop.close()
        return "ran", ran

    assert _outcomes(run) == EXPECTED


def test_langchain_checks_the_schema_default(keys):
    tools = pytest.importorskip("langchain_core.tools")

    from tenuo.exceptions import TenuoError
    from tenuo.langchain import guard

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        ran: List[Any] = []

        def export(table: str, limit: int = default) -> str:
            """Export rows."""
            ran.append((table, limit))
            return "ok"

        from tenuo import configure

        configure(issuer_key=root, trusted_roots=[root.public_key])
        (guarded,) = guard([tools.StructuredTool.from_function(export)], warrant.bind(holder))
        try:
            guarded.invoke(arguments)
        except TenuoError:
            return "refused", ran
        return "ran", ran

    assert _outcomes(run) == EXPECTED


def test_langgraph_checks_the_schema_default(keys):
    pytest.importorskip("langgraph")
    tools = pytest.importorskip("langchain_core.tools")

    from tenuo.langgraph import _authorize_tool_request

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        ran: List[Any] = []

        def export(table: str, limit: int = default) -> str:
            """Export rows."""
            ran.append((table, limit))
            return "ok"

        tool = tools.StructuredTool.from_function(export)
        request = SimpleNamespace(tool=tool, tool_call={"name": "export", "args": arguments, "id": "call-1"})
        message = _authorize_tool_request(
            request,
            lambda req: tool.invoke(req.tool_call["args"]),
            bw_factory=lambda req: warrant.bind(holder),
            trusted_roots=[root.public_key],
        )
        return ("refused" if getattr(message, "status", None) == "error" else "ran"), ran

    assert _outcomes(run) == EXPECTED


def test_crewai_checks_the_schema_default(keys):
    pytest.importorskip("crewai")
    pydantic = pytest.importorskip("pydantic")

    from tenuo.crewai import GuardBuilder

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        class ExportArgs(pydantic.BaseModel):
            table: str
            limit: int = default

        # CrewAI's own allow list requires every argument it names, so it names the ones this call sends.
        listed = {name: Wildcard() for name in arguments}
        guard = (
            GuardBuilder()
            .allow("export", **listed)
            .with_warrant(warrant, holder)
            .with_trusted_roots([root.public_key])
            .on_denial("skip")
            .build()
        )
        blocked = guard._create_hook()(
            SimpleNamespace(
                tool_name="export", tool_input=arguments, tool=SimpleNamespace(args_schema=ExportArgs), agent=None
            )
        )
        if blocked is False:
            return "refused", []
        return "ran", [(arguments["table"], arguments.get("limit", default))]

    assert _outcomes(run) == EXPECTED


def test_openai_checks_the_schema_default(keys):
    pytest.importorskip("openai")

    from tenuo.openai import WarrantDenied, verify_tool_call

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        schema = {"properties": {"table": {"type": "string"}, "limit": {"type": "integer", "default": default}}}
        try:
            verify_tool_call(
                "export", arguments, None, None, None, warrant, holder, [root.public_key],
                defaults=schema_defaults(schema, arguments),
            )
        except WarrantDenied:
            return "refused", []
        return "ran", [(arguments["table"], arguments.get("limit", default))]

    assert _outcomes(run) == EXPECTED


def test_google_adk_checks_the_function_default(keys):
    pytest.importorskip("google.adk")

    from tenuo.google_adk import TenuoGuard

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments):
        def export(table: str, limit: int = default, tool_context: Optional[Any] = None) -> str:
            return "ok"

        guard = TenuoGuard(warrant=warrant, signing_key=holder, trusted_roots=[root.public_key])
        tool = SimpleNamespace(name="export", func=export)
        denied = guard.before_tool(tool, dict(arguments), SimpleNamespace(state={}))
        if denied is not None:
            return "refused", []
        return "ran", [(arguments["table"], arguments.get("limit", default))]

    assert _outcomes(run) == EXPECTED


def test_an_a2a_skill_constraint_applies_to_the_default_too(keys):
    pytest.importorskip("starlette")
    import httpx

    from tenuo.a2a import A2AServer

    root, holder = keys
    warrant = (
        Warrant.mint_builder().capability("export", table=Exact("orders"), limit=Wildcard(), _optional=["limit"])
        .holder(holder.public_key).ttl(600).mint(root)
    )
    ran: List[Any] = []
    server = A2AServer(
        name="agent",
        url="https://agent.example.com",
        public_key=SigningKey.generate().public_key,
        trusted_issuers=[root.public_key],
        audit_log=io.StringIO(),
        require_audience=False,
    )

    @server.skill("export", constraints={"limit": Range(1, 200)})
    async def export(table: str, limit: int = TOO_MANY):
        ran.append((table, limit))
        return "ok"

    async def send(arguments):
        transport = httpx.ASGITransport(app=server.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            response = await client.post(
                "/a2a",
                json={
                    "jsonrpc": "2.0",
                    "method": "task/send",
                    "params": {"task": {"skill": "export", "arguments": arguments}},
                    "id": 1,
                },
                headers={
                    "X-Tenuo-Warrant": warrant.to_base64(),
                    "X-Tenuo-PoP": base64.urlsafe_b64encode(_proof(warrant, holder, arguments)).decode(),
                },
            )
        return response.json()

    assert "error" in asyncio.run(send({"table": "orders"}))
    assert ran == []
    assert "error" not in asyncio.run(send({"table": "orders", "limit": 5}))
    assert ran == [("orders", 5)]
