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
    # A default is passed only for an argument the call left out. One under a
    # name the call also sent belongs to another argument, and is refused.
    clash = _check(mode, keys, warrant, {"table": "orders", "limit": 5}, {"limit": 50})
    assert not clash.allowed and clash.constraint_violated == "limit"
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
    assert _check(mode, keys, warrant, {"table": "orders", "limit": 5}, {}).allowed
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


# --------------------------------------------------------------------------- less common shapes


def test_a_default_holding_nulls_is_still_a_plain_value():
    def tool(options={"cursor": None}, items=(None, 1)):  # noqa: B006
        return options, items

    assert callable_defaults(tool, ()) == {"options": {"cursor": None}, "items": [None, 1]}


def test_defaults_are_read_from_a_pydantic_model():
    pydantic = pytest.importorskip("pydantic")

    from tenuo._defaults import model_defaults, tool_defaults

    class Args(pydantic.BaseModel):
        table: str
        limit: int = 50
        stamp: int = pydantic.Field(default_factory=lambda: TOO_MANY)
        note: Optional[str] = None

    assert model_defaults(Args, {"table"}) == {"limit": 50, "stamp": COMPUTED, "note": None}
    # A validated instance holds the values in use, including what a factory produced.
    assert model_defaults(Args(table="orders"), {"table"}) == {"limit": 50, "stamp": TOO_MANY, "note": None}
    assert model_defaults(Args, {"table", "stamp"}) == {"limit": 50, "note": None}
    # The schema of a tool does not show a factory's value; the model does.
    assert tool_defaults(SimpleNamespace(args_schema=Args), {"table"})["stamp"] is COMPUTED


def test_defaults_are_named_as_an_extraction_config_names_them():
    from tenuo._defaults import extracted_defaults

    rules = [
        {"field": "max_size", "source": "body", "path": "maxSize"},
        {"field": "row_limit", "source": "body", "path": "query.limit"},
        {"field": "tenant", "source": "header", "path": "x-tenant"},
    ]
    config = SimpleNamespace(tool_rules=lambda tool: rules if tool == "read" else None)
    defaults = {"maxSize": TOO_MANY, "query": {"limit": 9}, "verbose": True, "x-tenant": "a"}
    assert extracted_defaults(config, "read", defaults) == {
        "max_size": TOO_MANY, "row_limit": 9, "verbose": True, "x-tenant": "a",
    }
    assert extracted_defaults(config, "read", {"maxSize": COMPUTED, "query": COMPUTED}) == {
        "max_size": COMPUTED, "row_limit": COMPUTED,
    }
    assert extracted_defaults(config, "other", defaults) == defaults
    # A list on the way cannot be followed, and two defaults cannot share a name.
    assert extracted_defaults(config, "read", {"query": [{"limit": 9}]}) == {"row_limit": COMPUTED}
    assert extracted_defaults(config, "read", {"maxSize": TOO_MANY, "max_size": 50}) == {"max_size": COMPUTED}


def test_a_value_only_the_check_holds_does_not_hide_the_tools_default(keys):
    """An extraction config can supply a value for the check that the tool never receives."""
    root, holder = keys
    warrant = _read_file_warrant(keys)
    sent = {"path": "/data/a"}

    def check(defaults):
        return enforce_tool_call(
            "read_file",
            sent,
            warrant.bind(holder),
            trusted_roots=[root.public_key],
            pop_args=sent,
            constraint_args={**sent, "max_size": 50},
            defaults=defaults,
        )

    assert check({}).allowed
    assert not check({"max_size": TOO_MANY}).allowed
    assert check({"max_size": 1024}).allowed


CONFIG = """
version: "1"
tools:
  read_file:
    description: "read_file"
    constraints:
      path:
        from: body
        path: "path"
        required: true
      max_size:
        from: body
        path: "maxSize"
        type: integer
"""


def _read_file_warrant(keys):
    from tenuo import Subpath

    root, holder = keys
    return (
        Warrant.mint_builder()
        .capability("read_file", path=Subpath("/data"), max_size=Range(0, 2048), _optional=["max_size"])
        .holder(holder.public_key)
        .ttl(600)
        .mint(root)
    )


def test_fastmcp_with_an_extraction_config_checks_the_default_under_its_field(keys, tmp_path):
    fastmcp = pytest.importorskip("fastmcp")
    pydantic = pytest.importorskip("pydantic")
    from fastmcp.exceptions import ToolError

    from tenuo import CompiledMcpConfig, McpConfig
    from tenuo.mcp import MCPVerifier, TenuoMiddleware

    root, holder = keys
    warrant = _read_file_warrant(keys)
    (tmp_path / "config.yaml").write_text(CONFIG)
    config = CompiledMcpConfig.compile(McpConfig.from_file(str(tmp_path / "config.yaml")))

    def run(default, arguments):
        ran: List[Any] = []
        verifier = MCPVerifier(
            authorizer=Authorizer(trusted_roots=[root.public_key]), config=config, control_plane=False
        )
        server = fastmcp.FastMCP("files", middleware=[TenuoMiddleware(verifier)])

        @server.tool()
        def read_file(path: str, maxSize: int = default) -> str:  # noqa: N803
            ran.append((path, maxSize))
            return "ok"

        carrier = {
            "warrant": warrant.to_base64(),
            "signature": base64.b64encode(_proof(warrant, holder, arguments, "read_file")).decode(),
        }

        async def call():
            async with fastmcp.Client(server) as client:
                await client.call_tool("read_file", {**arguments, "_tenuo": carrier})

        try:
            asyncio.run(call())
        except ToolError:
            return "refused", ran
        return "ran", ran

    assert run(TOO_MANY, {"path": "/data/a"}) == ("refused", [])
    assert run(1024, {"path": "/data/a"}) == ("ran", [("/data/a", 1024)])
    assert run(TOO_MANY, {"path": "/data/a", "maxSize": 5}) == ("ran", [("/data/a", 5)])
    computed = pydantic.Field(default_factory=lambda: TOO_MANY)
    assert run(computed, {"path": "/data/a"}) == ("refused", [])

    # A default the config supplies is handed to the tool, so the tool's own is not used.
    with_default = CONFIG + "        default: 1024\n"
    (tmp_path / "config.yaml").write_text(with_default)
    config = CompiledMcpConfig.compile(McpConfig.from_file(str(tmp_path / "config.yaml")))
    assert run(TOO_MANY, {"path": "/data/a"}) == ("ran", [("/data/a", 1024)])


def test_the_mcp_client_names_defaults_as_its_extraction_config_does(tmp_path):
    pytest.importorskip("mcp")
    from tenuo import CompiledMcpConfig, McpConfig
    from tenuo.mcp import SecureMCPClient

    (tmp_path / "config.yaml").write_text(CONFIG)
    client = SecureMCPClient("python", [])
    schema = {"properties": {"path": {"type": "string"}, "maxSize": {"type": "integer", "default": TOO_MANY}}}
    client._tools = [SimpleNamespace(name="read_file", inputSchema=schema, input_schema=schema)]
    assert client._tool_defaults("read_file", {"path": "/data/a"}) == {"maxSize": TOO_MANY}
    client.compiled_config = CompiledMcpConfig.compile(McpConfig.from_file(str(tmp_path / "config.yaml")))
    assert client._tool_defaults("read_file", {"path": "/data/a"}) == {"max_size": TOO_MANY}
    assert client._checked_names("read_file", {"maxSize": COMPUTED}) == {"max_size": COMPUTED}


def test_autogen_checks_the_parameters_after_a_payload(keys):
    from tenuo import configure
    from tenuo.autogen import guard_tool
    from tenuo.exceptions import AuthorizationDenied

    root, holder = keys
    warrant = _warrant(keys)
    configure(issuer_key=root, trusted_roots=[root.public_key])

    def run(default):
        ran: List[Any] = []

        def export(payload: Dict[str, Any], limit: int = default) -> str:
            ran.append((payload["table"], limit))
            return "ok"

        try:
            guard_tool(export, warrant.bind(holder), tool_name="export")({"table": "orders"})
        except AuthorizationDenied:
            return "refused", ran
        return "ran", ran

    assert run(TOO_MANY) == ("refused", [])
    assert run(50) == ("ran", [("orders", 50)])

    # A payload field named like a later parameter is refused: the two cannot be told apart.
    def export(payload: Dict[str, Any], limit: int = TOO_MANY) -> str:
        raise AssertionError("must not run")

    from tenuo.exceptions import TenuoError

    with pytest.raises(TenuoError):
        guard_tool(export, warrant.bind(holder), tool_name="export")({"table": "orders", "limit": 5})


def test_fastapi_refuses_a_name_declared_with_two_defaults(keys):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI
    from fastapi.testclient import TestClient

    from tenuo.fastapi import SecurityContext, TenuoGuard, configure_tenuo

    root, holder = keys
    warrant = _warrant(keys)
    ran: List[Any] = []
    app = FastAPI()
    configure_tenuo(app, trusted_issuers=[root.public_key])

    def page(limit: int = 50) -> int:
        return limit

    @app.get("/export")
    def export(
        table: str,
        limit: int = TOO_MANY,
        size: int = Depends(page),
        ctx: SecurityContext = Depends(TenuoGuard("export")),
    ):
        ran.append((table, limit, size))
        return {}

    def get(arguments):
        return TestClient(app).get(
            "/export",
            params=arguments,
            headers={
                "X-Tenuo-Warrant": warrant.to_base64(),
                "X-Tenuo-PoP": base64.b64encode(_proof(warrant, holder, arguments)).decode(),
            },
        )

    assert get({"table": "orders"}).status_code != 200
    assert ran == []
    assert get({"table": "orders", "limit": 5}).status_code == 200
    assert ran == [("orders", 5, 5)]


def test_an_a2a_skill_constraint_refuses_a_default_it_cannot_read(keys):
    pytest.importorskip("starlette")
    import httpx

    from tenuo.a2a import A2AServer

    root, holder = keys
    warrant = Warrant.mint_builder().capability("export", table=Exact("orders")).holder(holder.public_key).ttl(600).mint(root)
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
    async def export(table: str, limit: Any = object()):  # noqa: B008
        ran.append(table)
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


def test_langgraph_refuses_a_default_factory_it_cannot_read(keys):
    pytest.importorskip("langgraph")
    tools = pytest.importorskip("langchain_core.tools")
    pydantic = pytest.importorskip("pydantic")

    from tenuo.langgraph import _authorize_tool_request

    root, holder = keys
    warrant = _warrant(keys)
    ran: List[Any] = []

    class ExportArgs(pydantic.BaseModel):
        table: str
        limit: int = pydantic.Field(default_factory=lambda: TOO_MANY)

    def export(table: str, limit: int = 0) -> str:
        """Export rows."""
        ran.append((table, limit))
        return "ok"

    tool = tools.StructuredTool.from_function(export, args_schema=ExportArgs)

    def run(arguments):
        request = SimpleNamespace(tool=tool, tool_call={"name": "export", "args": arguments, "id": "call-1"})
        message = _authorize_tool_request(
            request,
            lambda req: tool.invoke(req.tool_call["args"]),
            bw_factory=lambda req: warrant.bind(holder),
            trusted_roots=[root.public_key],
        )
        return "refused" if getattr(message, "status", None) == "error" else "ran"

    assert run({"table": "orders"}) == "refused"
    assert ran == []
    assert run({"table": "orders", "limit": 5}) == "ran"
    assert ran == [("orders", 5)]


def _chat_response(arguments):
    import json

    call = SimpleNamespace(
        id="call_0", type="function", function=SimpleNamespace(name="export", arguments=json.dumps(arguments))
    )
    message = SimpleNamespace(role="assistant", content=None, tool_calls=[call], function_call=None)
    return SimpleNamespace(id="r", model="m", choices=[SimpleNamespace(index=0, message=message, finish_reason="tool_calls")])


def test_openai_reads_defaults_from_the_tools_the_request_declares(keys):
    pytest.importorskip("openai")
    from unittest.mock import MagicMock as Mock

    from tenuo.openai import WarrantDenied, guard

    root, holder = keys
    warrant = _warrant(keys)

    def run(default, arguments, shape):
        parameters = {"type": "object", "properties": {"table": {"type": "string"}, "limit": {"type": "integer", "default": default}}}
        offered = {
            "chat": {"tools": [{"type": "function", "function": {"name": "export", "parameters": parameters}}]},
            "responses": {"tools": [{"type": "function", "name": "export", "parameters": parameters}]},
            "legacy": {"functions": [{"name": "export", "parameters": parameters}]},
        }[shape]
        raw = Mock()
        raw.chat.completions.create.return_value = _chat_response(arguments)
        client = guard(raw, warrant=warrant, signing_key=holder, trusted_roots=[root.public_key])
        try:
            client.chat.completions.create(model="m", messages=[], **offered)
        except WarrantDenied:
            return "refused"
        return "ran"

    for shape in ("chat", "responses", "legacy"):
        assert run(TOO_MANY, {"table": "orders"}, shape) == "refused", shape
        assert run(50, {"table": "orders"}, shape) == "ran", shape
        assert run(TOO_MANY, {"table": "orders", "limit": 5}, shape) == "ran", shape


def test_openai_reads_a_parsed_call_from_the_model_it_was_validated_into(keys):
    pytest.importorskip("openai")
    pydantic = pytest.importorskip("pydantic")

    from tenuo.openai import _tool_call_defaults

    class Export(pydantic.BaseModel):
        table: str
        limit: int = pydantic.Field(default_factory=lambda: TOO_MANY)

    call = SimpleNamespace(function=SimpleNamespace(name="export", parsed_arguments=Export(table="orders")))
    assert _tool_call_defaults(call, None, "export", {"table": "orders"}) == {"limit": TOO_MANY}
    plain = SimpleNamespace(function=SimpleNamespace(name="export", arguments="{}"))
    schema = {"properties": {"limit": {"default": 50}}}
    assert _tool_call_defaults(plain, {"export": schema}, "export", {"table": "orders"}) == {"limit": 50}
    assert _tool_call_defaults(None, None, "export", {"table": "orders"}) == {}


def test_fastapi_refuses_a_path_value_and_a_query_default_under_one_name(keys):
    pytest.importorskip("fastapi")
    from fastapi import Depends, FastAPI, Query
    from fastapi.testclient import TestClient

    from tenuo.fastapi import SecurityContext, TenuoGuard, configure_tenuo

    root, holder = keys
    warrant = (
        Warrant.mint_builder().capability("export", limit=Range(1, 200), _optional=["limit"])
        .holder(holder.public_key).ttl(600).mint(root)
    )
    ran: List[Any] = []
    app = FastAPI()
    configure_tenuo(app, trusted_issuers=[root.public_key])

    def page(size: int = Query(TOO_MANY, alias="limit")) -> int:
        return size

    @app.get("/export/{limit}")
    def export(limit: int, size: int = Depends(page), ctx: SecurityContext = Depends(TenuoGuard("export"))):
        ran.append((limit, size))
        return {}

    def get(url, signed):
        return TestClient(app).get(
            url,
            headers={
                "X-Tenuo-Warrant": warrant.to_base64(),
                "X-Tenuo-PoP": base64.b64encode(_proof(warrant, holder, signed)).decode(),
            },
        )

    # The path gives 5, but the dependency would run with its own default.
    assert get("/export/5", {"limit": 5}).status_code != 200
    assert ran == []


def _adk_guard(keys, warrant, **options):
    from tenuo.google_adk import TenuoGuard

    root, holder = keys
    return TenuoGuard(warrant=warrant, signing_key=holder, trusted_roots=[root.public_key], **options)


def test_google_adk_names_the_refused_default_in_its_denial(keys):
    warrant = _warrant(keys)

    def export(table: str, limit: int = TOO_MANY) -> str:
        return "ok"

    denied = _adk_guard(keys, warrant).before_tool(
        SimpleNamespace(name="export", func=export), {"table": "orders"}, SimpleNamespace(state={})
    )
    assert denied is not None
    assert "limit" in str(denied) and str(TOO_MANY) in str(denied)


def test_google_adk_checks_a_default_under_the_name_its_map_gives_it(keys):
    warrant = _warrant(keys)
    context = SimpleNamespace(state={})
    guard = _adk_guard(keys, warrant, arg_map={"export": {"maxRows": "limit"}})

    def export(table: str, maxRows: int = TOO_MANY) -> str:  # noqa: N803
        return "ok"

    def within(table: str, maxRows: int = 50) -> str:  # noqa: N803
        return "ok"

    def twice(table: str, maxRows: int = TOO_MANY, limit: int = 50) -> str:  # noqa: N803
        return "ok"

    sent = {"table": "orders"}
    assert guard.before_tool(SimpleNamespace(name="export", func=export), dict(sent), context) is not None
    assert guard.before_tool(SimpleNamespace(name="export", func=within), dict(sent), context) is None
    # Two defaults under one name cannot both be checked.
    assert guard.before_tool(SimpleNamespace(name="export", func=twice), dict(sent), context) is not None
    # Nor can a sent value and a default that is checked under its name.
    assert guard.before_tool(SimpleNamespace(name="export", func=export), {**sent, "limit": 5}, context) is not None
