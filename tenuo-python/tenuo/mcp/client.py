"""
Secure MCP Client with Tenuo Authorization.

Wraps the MCP Python SDK to add cryptographic authorization for tool calls.
"""

import asyncio
import logging
import random
import re
import sys
import time
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any, Callable, Dict, List, Literal, Optional, Union

from .._defaults import extracted_defaults, schema_defaults
from .._enforcement import EnforcementResult, enforce_tool_call_async
from ..meta import argument_json, signed_arguments
from ..approval import ApprovalHandler
from ..config import allow_passthrough, is_configured
from ..decorators import key_scope, warrant_scope
from ..exceptions import (
    RevokedError,
    AuthorizationDenied,
    ConfigurationError,
    ConstraintViolation,
    ExpiredError,
    InsufficientApprovals,
    MCPToolCallError,
    ToolNotAuthorized,
)
from ..validation import ValidationResult

logger = logging.getLogger(__name__)


def _constraint_view(
    pop_args: Dict[str, Any], extracted: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Merge extraction without losing values before policy-aware enforcement."""
    view = dict(pop_args)
    if extracted is not None:
        view.update(extracted)
    return view


# Optional MCP import (requires Python 3.10+)
try:
    from mcp import ClientSession, StdioServerParameters  # type: ignore[import-not-found]
    from mcp.client.sse import sse_client  # type: ignore[import-not-found]
    from mcp.client.stdio import stdio_client  # type: ignore[import-not-found]
    from mcp.types import Tool as MCPTool  # type: ignore[import-not-found]

    from ._compat import (
        MCP_V2,
        call_tool_with_meta,
        tool_input_schema,
        call_tool_result_is_error,
        call_tool_result_structured_content,
        open_streamable_http_transport,
    )

    MCP_AVAILABLE = True
except ImportError:
    MCP_AVAILABLE = False
    ClientSession = object  # type: ignore
    StdioServerParameters = object  # type: ignore
    MCPTool = object  # type: ignore


if sys.version_info < (3, 10) and MCP_AVAILABLE:
    # Should not happen if installed correctly, but guard anyway
    MCP_AVAILABLE = False


_CONSTRAINT_PREFIX = re.compile(r"^Constraint '(?P<field>[^']+)' not satisfied:\s*")
_WARRANT_ID_IN_REASON = re.compile(r"Warrant '(?P<id>[^']+)' has (?:expired|been revoked)")

WarrantInjection = Union[bool, Literal["argument"]]


def _warrant_injection_mode(value: WarrantInjection) -> Literal["none", "meta", "argument"]:
    """Normalize the backwards-compatible public injection setting."""
    if value is False:
        return "none"
    if value is True:
        return "meta"
    if value == "argument":
        return "argument"
    raise ValueError("inject_warrant must be False, True, or 'argument'")


def _warrant_id_for(result: "EnforcementResult", reason: str) -> str:
    """Best-effort warrant id for an exception: the result's field, else parsed from the reason."""
    warrant_id = getattr(result, "warrant_id", None)
    if isinstance(warrant_id, str) and warrant_id:
        return warrant_id
    match = _WARRANT_ID_IN_REASON.search(reason)
    return match.group("id") if match else "unknown"


def _raise_for_denial(result: "EnforcementResult", tool_name: str) -> None:
    """Raise the typed exception for a denied EnforcementResult.

    ``denial_reason`` is already a complete sentence, so each exception is built
    from its structured parts rather than re-wrapping the sentence: the message
    reads once, and ``details`` carries the tool, field, or warrant id.
    """
    reason = result.denial_reason or "Authorization denied"
    etype = result.error_type or ""
    if etype == "constraint_violation":
        field = result.constraint_violated or ""
        match = _CONSTRAINT_PREFIX.match(reason)
        if match:
            field = field or match.group("field")
            reason = reason[match.end() :] or "value does not match constraint"
        raise ConstraintViolation(field or tool_name, reason)
    if etype in {"tool_not_allowed", "tool_not_authorized"}:
        raise ToolNotAuthorized(tool=tool_name)
    if etype == "expired":
        raise ExpiredError(_warrant_id_for(result, reason))
    if etype == "revoked":
        raise RevokedError(_warrant_id_for(result, reason), reason=reason)
    if etype == "insufficient_approvals":
        meta = result.approval_metadata or {}
        raise InsufficientApprovals(
            required=meta.get("need", 0),
            received=meta.get("got", 0),
            detail=reason,
        )
    raise AuthorizationDenied(tool=tool_name, reason=reason)


def _extract_tenuo_error_code(structured: Any) -> Optional[int]:
    """Extract the JSON-RPC error code from ``structuredContent.tenuo.code``."""
    if isinstance(structured, dict):
        tenuo_block = structured.get("tenuo")
        if isinstance(tenuo_block, dict):
            code = tenuo_block.get("code")
            if isinstance(code, int):
                return code
    return None


def _safe_mcp_tool_error_message(content: Any, tool_name: str) -> str:
    """Best-effort user-facing text when ``CallToolResult.isError`` is true.

    Avoids assuming non-empty ``content`` or that the first block is text (MCP
    allows empty error payloads and arbitrary content types).
    """
    blocks = content if isinstance(content, list) else []
    for block in blocks:
        if getattr(block, "type", None) == "text":
            text = getattr(block, "text", None)
            if isinstance(text, str) and text.strip():
                return text
    return f"Tool '{tool_name}' returned an error"


class SecureMCPClient:
    """
    MCP client with Tenuo authorization.

    Wraps the MCP Python SDK and automatically protects tool calls with warrants.
    Supports stdio (local subprocess), SSE, and StreamableHTTP transports.

    Stdio (local subprocess):
        async with SecureMCPClient("python", ["mcp_server.py"]) as client:
            async with mint(Capability("read_file", path=Pattern("/data/*"))):
                result = await client.tools["read_file"](path="/data/file.txt")

    SSE (remote server, legacy HTTP transport):
        async with SecureMCPClient(
            url="https://mcp.example.com/sse",
            transport="sse",
            inject_warrant=True,
        ) as client:
            async with mint(Capability("read_file", path=Pattern("/data/*"))):
                result = await client.tools["read_file"](path="/data/file.txt")

    StreamableHTTP (remote server, current HTTP transport):
        async with SecureMCPClient(
            url="https://mcp.example.com/mcp",
            transport="http",
            headers={"Authorization": "Bearer <token>"},
            inject_warrant=True,
        ) as client:
            async with mint(Capability("read_file", path=Pattern("/data/*"))):
                result = await client.tools["read_file"](path="/data/file.txt")
    """

    tasks: bool = False
    task_timeout: Optional[float] = 3600.0

    def __init__(
        self,
        command: Optional[str] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
        config_path: Optional[str] = None,
        register_config: Optional[bool] = None,
        inject_warrant: WarrantInjection = False,
        url: Optional[str] = None,
        transport: Literal["stdio", "sse", "http"] = "stdio",
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 30.0,
        sse_read_timeout: float = 300.0,
        auth: Optional[Any] = None,
        approval_handler: Optional[ApprovalHandler] = None,
        tasks: bool = False,
        task_timeout: Optional[float] = 3600.0,
    ):
        """
        Initialize MCP client.

        Stdio transport (local subprocess):
            command: Command to run MCP server ("python" or "node")
            args: Arguments to pass to server (e.g., ["server.py"])
            env: Environment variables for server process

        HTTP transports (remote server):
            url: MCP server endpoint URL
            transport: "sse" for legacy SSE transport, "http" for StreamableHTTP
            headers: HTTP headers to include in every request (e.g., Authorization)
            timeout: HTTP request timeout in seconds (default 30)
            sse_read_timeout: SSE stream read timeout in seconds (default 300)
            auth: httpx.Auth instance for authentication (e.g., httpx.BasicAuth(...))

        Common:
            config_path: Path to mcp-config.yaml (optional)
            register_config: If ``True``, register the loaded config into global
                ``TenuoConfig`` so ``@guard`` decorators can use it. Defaults to
                ``False`` — call ``configure(mcp_config=...)`` explicitly if you
                need global registration.
            inject_warrant: Inject warrants into tool calls for server-side
                verification (default: False). Set ``True`` to use
                ``params._meta.tenuo`` or ``"argument"`` to use the reserved
                ``arguments._tenuo`` carrier for gateways that strip ``_meta``.
            approval_handler: Optional callable for warrant approval gates.
                Receives an ``ApprovalRequest`` and returns ``SignedApproval``
                (or raises ``ApprovalDenied``). Used during local enforcement
                (``warrant_context=True``).
            tasks: Advertise the MCP Tasks extension (SEP-2663, MCP SDK 2.x).
                A server may then run a call as a task; ``call_tool`` polls it
                to the final result, and ``call_tool_task`` returns a
                :class:`~tenuo.mcp.TenuoTask` handle. Every ``tasks/*``
                request is signed with the warrant that created the task.
                Default ``False``.
            task_timeout: Longest ``call_tool`` waits for a task to finish, in
                seconds (default 3600; ``None`` waits until the task ends).
        """
        if not MCP_AVAILABLE:
            raise ImportError('MCP SDK not installed. Install with: uv pip install "tenuo[mcp]"')
        if tasks and not MCP_V2:
            raise ConfigurationError(
                "tasks=True needs the MCP SDK 2.x (2026-07-28 protocol); "
                "the installed SDK has no tasks extension support."
            )

        from tenuo._extension import require_extension
        require_extension("SecureMCPClient")

        if transport == "stdio" and command is None:
            raise ValueError(
                "transport='stdio' requires 'command'. "
                "For HTTP transports use transport='sse' or transport='http' with url=."
            )
        if transport in ("sse", "http") and url is None:
            raise ValueError(
                f"transport='{transport}' requires 'url'. "
                "Provide the MCP server endpoint URL."
            )

        _warrant_injection_mode(inject_warrant)

        self.command = command
        self.args = args or []
        self.env = env
        self.config_path = config_path
        self.inject_warrant = inject_warrant
        self.url = url
        self.transport = transport
        self.headers = headers
        self.timeout = timeout
        self.sse_read_timeout = sse_read_timeout
        self.auth = auth
        self._approval_handler = approval_handler
        self.tasks = tasks
        self.task_timeout = task_timeout

        from ..control_plane import get_or_create
        self._control_plane = get_or_create()

        self.session: Optional[ClientSession] = None
        self.exit_stack = AsyncExitStack()
        self._tools: Optional[List[MCPTool]] = None
        self._wrapped_tools: Dict[str, Callable] = {}
        self._connect_lock = asyncio.Lock()
        self._reconnect_delay: float = 0.0

        # Load MCP config if provided
        self.mcp_config = None
        self.compiled_config = None
        if config_path:
            from tenuo_core import CompiledMcpConfig, McpConfig

            self.mcp_config = McpConfig.from_file(config_path)
            self.compiled_config = CompiledMcpConfig.compile(self.mcp_config)

            should_register = register_config if register_config is not None else False

            # Optionally register with global config
            if should_register:
                import warnings

                from ..config import configure as tenuo_configure
                from ..config import get_config

                existing_config = get_config()
                if existing_config and existing_config.mcp_config is not None:
                    warnings.warn(
                        "Overwriting existing MCP config in global configuration. "
                        "Consider calling configure(mcp_config=...) explicitly.",
                        UserWarning,
                        stacklevel=2,
                    )

                if existing_config:
                    # Preserve existing settings, just add MCP config
                    tenuo_configure(
                        issuer_key=existing_config.issuer_key,
                        trusted_roots=existing_config.trusted_roots,
                        default_ttl=existing_config.default_ttl,
                        clock_tolerance=existing_config.clock_tolerance,
                        pop_window_secs=existing_config.pop_window_secs,
                        pop_max_windows=existing_config.pop_max_windows,
                        mcp_config=self.compiled_config,
                        dev_mode=existing_config.dev_mode,
                        allow_passthrough=existing_config.allow_passthrough,
                        allow_self_signed=existing_config.allow_self_signed,
                        strict_mode=existing_config.strict_mode,
                        warn_on_missing_warrant=existing_config.warn_on_missing_warrant,
                        max_missing_warrant_warnings=existing_config.max_missing_warrant_warnings,
                    )
                else:
                    # No existing config, just register MCP
                    tenuo_configure(mcp_config=self.compiled_config)

    @classmethod
    def local(cls, *, path=None, warrant, key="agent", **kwargs):
        """Connect with a warrant, key and trust reloaded from a local workspace before each call."""
        from ..local_cli.integrations import local_mcp_client

        return local_mcp_client(path=path, warrant=warrant, key=key, **kwargs)

    async def __aenter__(self):
        """Connect to MCP server."""
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Disconnect from MCP server."""
        await self.close()

    async def connect(self):
        """Connect to the MCP server using the configured transport.

        Safe to call multiple times; subsequent calls on an already-connected
        client tear down the previous connection first.  Serialized by an
        internal lock so concurrent callers don't race.
        """
        async with self._connect_lock:
            await self._connect_unlocked()

    async def _connect_unlocked(self):
        if self.session is not None:
            logger.debug("Tearing down existing MCP session before reconnecting")
            try:
                await self.exit_stack.aclose()
            except Exception:
                logger.warning("Error closing previous MCP session", exc_info=True)
            self.exit_stack = AsyncExitStack()
            self.session = None
            self._tools = None
            self._wrapped_tools = {}

        if self.transport == "stdio":
            server_params = StdioServerParameters(
                command=self.command, args=self.args, env=self.env
            )
            stdio_transport = await self.exit_stack.enter_async_context(
                stdio_client(server_params)
            )
            read_stream, write_stream = stdio_transport

        elif self.transport == "sse":
            sse_transport = await self.exit_stack.enter_async_context(
                sse_client(
                    url=self.url,
                    headers=self.headers,
                    timeout=self.timeout,
                    sse_read_timeout=self.sse_read_timeout,
                    auth=self.auth,
                )
            )
            read_stream, write_stream = sse_transport

        elif self.transport == "http":
            http_transport = await self.exit_stack.enter_async_context(
                open_streamable_http_transport(
                    url=self.url,
                    headers=self.headers,
                    timeout=self.timeout,
                    sse_read_timeout=self.sse_read_timeout,
                    auth=self.auth,
                )
            )
            # The transport yields a 3-tuple; third element is session-ID callback
            read_stream, write_stream, _ = http_transport

        else:
            raise ValueError(
                f"Unknown transport: {self.transport!r}. Use 'stdio', 'sse', or 'http'."
            )

        # Create session
        session_options: Dict[str, Any] = {}
        if self.tasks:
            from ._tasks_client import task_session_options

            session_options = task_session_options()
        self.session = await self.exit_stack.enter_async_context(
            ClientSession(read_stream, write_stream, **session_options)
        )

        # Initialize protocol. Tasks exist only on the 2026-07-28 era, which
        # is negotiated by server/discover; the legacy handshake strips them.
        negotiated = False
        if self.tasks:
            try:
                await asyncio.wait_for(self.session.discover(), timeout=self.timeout)
                negotiated = True
            except Exception as exc:
                logger.warning(
                    "MCP server/discover failed (%s); falling back to initialize, "
                    "where the server cannot run calls as tasks.",
                    type(exc).__name__,
                )
        if not negotiated:
            await asyncio.wait_for(self.session.initialize(), timeout=self.timeout)

        # Discover tools
        response = await asyncio.wait_for(self.session.list_tools(), timeout=self.timeout)
        self._tools = response.tools

        # Pre-populate protected tools for the .tools property
        self._wrapped_tools = {}
        for tool in self._tools:
            self._wrapped_tools[tool.name] = self.create_protected_tool(tool)

    async def close(self):
        """Close the MCP connection and clear all session state.

        Transport teardown can race with the SDK's own background tasks (a
        post-writer sending on a memory stream that was just closed). Those
        surface as anyio ``ClosedResourceError`` / ``BrokenResourceError``,
        sometimes wrapped in an ``ExceptionGroup``. They carry no information
        once the connection is going away, so they are logged and dropped;
        anything else propagates. State is cleared either way.
        """
        async with self._connect_lock:
            try:
                await self.exit_stack.aclose()
            except Exception as exc:
                if not self._is_teardown_noise(exc):
                    raise
                logger.debug("Ignored transport teardown error on close: %r", exc)
            finally:
                self.exit_stack = AsyncExitStack()
                self.session = None
                self._tools = None
                self._wrapped_tools = {}

    @classmethod
    def _is_teardown_noise(cls, exc: BaseException) -> bool:
        """True when ``exc`` is only connection-teardown errors (possibly grouped)."""
        nested = getattr(exc, "exceptions", None)
        if isinstance(nested, (list, tuple)):
            return len(nested) > 0 and all(cls._is_teardown_noise(sub) for sub in nested)
        return cls._is_connection_error(exc)

    @staticmethod
    def _is_connection_error(exc: BaseException) -> bool:
        """Return True if exc is a recoverable transport/connection error."""
        try:
            from anyio import ClosedResourceError, BrokenResourceError, EndOfStream
            if isinstance(exc, (ClosedResourceError, BrokenResourceError, EndOfStream)):
                return True
        except ImportError:
            pass
        if isinstance(exc, EOFError):
            return True
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
            return True
        if isinstance(exc, OSError) and exc.errno in (
            32,   # EPIPE
            54,   # ECONNRESET (macOS)
            104,  # ECONNRESET (Linux)
            110,  # ETIMEDOUT
        ):
            return True
        return False

    _RECONNECT_BASE_DELAY = 0.5
    _RECONNECT_MAX_DELAY = 30.0

    async def _reconnect(self) -> None:
        """Close the current session and reconnect using the same configuration.

        Serialized by the connect lock so that concurrent callers that both
        see a connection error don't race through teardown/setup.  Uses
        exponential backoff with jitter to avoid hammering a down server.
        """
        async with self._connect_lock:
            if self._reconnect_delay > 0:
                jittered = self._reconnect_delay * (0.5 + random.random())
                logger.info(
                    "MCP reconnect backoff: %.1fs before retry to %s",
                    jittered,
                    self.url or self.command,
                )
                await asyncio.sleep(jittered)

            logger.info("MCP session lost; reconnecting to %s...", self.url or self.command)
            try:
                await self.exit_stack.aclose()
            except Exception:
                logger.warning("Error closing MCP session during reconnect", exc_info=True)
            self.exit_stack = AsyncExitStack()
            self.session = None
            self._tools = None
            self._wrapped_tools = {}
            try:
                await self._connect_unlocked()
                self._reconnect_delay = 0.0
            except Exception:
                self._reconnect_delay = min(
                    max(self._reconnect_delay, self._RECONNECT_BASE_DELAY) * 2,
                    self._RECONNECT_MAX_DELAY,
                )
                raise

    def _tool_defaults(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Values the listed tool will use for arguments this call leaves out."""
        for tool in self._tools or ():
            if getattr(tool, "name", None) == tool_name:
                return self._checked_names(tool_name, schema_defaults(tool_input_schema(tool), arguments))
        return {}

    def _checked_names(self, tool_name: str, defaults: Dict[str, Any]) -> Dict[str, Any]:
        """Name each default as the warrant does: by extracted field when a config maps arguments."""
        if defaults and self.compiled_config:
            return extracted_defaults(self.compiled_config, tool_name, defaults)
        return defaults

    async def get_tools(self) -> List[MCPTool]:
        """
        Get available MCP tools.

        Returns list of MCP Tool objects with name, description, input schema.
        """
        if self.session is None:
            raise RuntimeError(
                "Not connected to MCP server. "
                "Use 'async with SecureMCPClient(...) as client:' or call await client.connect() first."
            )

        if self._tools is None:
            # Serialize lazy discovery to avoid duplicate list_tools calls when
            # concurrent callers race on first access.
            async with self._connect_lock:
                if self._tools is None:
                    if self.session is None:
                        raise RuntimeError(
                            "Not connected to MCP server. "
                            "Use 'async with SecureMCPClient(...) as client:' or call await client.connect() first."
                        )
                    response = await self.session.list_tools()  # type: ignore[union-attr]
                    self._tools = response.tools
        return self._tools

    @property
    def tools(self) -> Dict[str, Callable]:
        """
        Get all MCP tools as protected Python functions.

        Returns a snapshot so callers always see a consistent dict even if
        a concurrent ``_reconnect`` is rebuilding ``_wrapped_tools``.
        """
        wrapped = self._wrapped_tools
        if not wrapped and self.session is not None:
            try:
                if self._tools:
                    built: Dict[str, Callable] = {}
                    for tool in self._tools:
                        built[tool.name] = self.create_protected_tool(tool)
                    # Publish atomically so callers never observe partial wraps.
                    self._wrapped_tools = built
                    wrapped = built
            except Exception as exc:
                logger.warning("Failed to wrap MCP tools: %s", exc, exc_info=True)

        return dict(wrapped)

    async def validate_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
    ) -> "ValidationResult":
        """
        Check if a tool call would be authorized under the current warrant.

        This is a local dry-run check. It does not supply approvals, so
        approval-gate-protected tools will always appear as unauthorized here.
        Use :meth:`call_tool` with ``approvals=`` for the real invocation.

        Args:
            tool_name: Name of the tool
            arguments: Arguments for the tool

        Returns:
            ValidationResult
        """
        from ..validation import ValidationResult

        warrant = warrant_scope()
        keypair = key_scope()

        if warrant is None:
            return ValidationResult.fail(
                "No active warrant in context", suggestions=["Wrap your call in 'async with mint(...):'"]
            )

        if keypair is None:
            return ValidationResult.fail(
                "No signing key in context", suggestions=["Call configure(issuer_key=...) or use key_scope()"]
            )

        # Create BoundWarrant for enforcement
        try:
            bound_warrant = warrant.bind(keypair)
        except Exception as exc:
            return ValidationResult.fail(
                f"Failed to bind warrant to signing key: {exc}",
                suggestions=["Ensure the active key matches the warrant holder"],
            )

        pop_args = signed_arguments(arguments)
        constraint_args = _constraint_view(pop_args)
        if self.compiled_config:
            try:
                result = self.compiled_config.extract_constraints(tool_name, arguments)
                constraint_args = _constraint_view(pop_args, dict(result.constraints))
            except Exception:
                logger.warning(
                    "Constraint extraction failed for '%s'; falling back to raw arguments",
                    tool_name,
                    exc_info=True,
                )

        # Dry-run local enforcement mirroring real call semantics:
        # - PoP/auth path uses raw wire args (pop_args)
        # - constraint matching uses extracted args when config is present
        enforcement: EnforcementResult = await enforce_tool_call_async(
            tool_name=tool_name,
            tool_args=arguments,
            pop_args=pop_args,
            constraint_args=constraint_args,
            bound_warrant=bound_warrant,
            # Dry run: nothing executes, so nothing is consumed.
            consumption_store=False,
            defaults=self._tool_defaults(tool_name, pop_args),
        )

        if self._control_plane is not None:
            try:
                self._control_plane.emit_for_enforcement(enforcement, chain_result=enforcement.chain_result)
            except Exception:
                logger.warning(
                    "Control plane emission failed for '%s'; audit event lost",
                    tool_name,
                    exc_info=True,
                )

        if enforcement.allowed:
            return ValidationResult.ok()
        else:
            logger.warning(
                f"MCP tool '{tool_name}' denied: {enforcement.denial_reason}",
                extra={"tool": tool_name, "args_keys": list(arguments.keys())}
            )
            return ValidationResult.fail(
                reason=enforcement.denial_reason or "Authorization denied",
                suggestions=[],
            )

    async def call_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        warrant_context: bool = True,
        inject_warrant: Optional[WarrantInjection] = None,
        approvals: Optional[List] = None,
        timeout: float = 30.0,
        raise_on_tool_error: bool = True,
        *,
        _as_task: bool = False,
    ) -> Any:
        """
        Call an MCP tool with Tenuo authorization.

        With ``tasks=True`` on the client, a call the server runs as a task
        is polled to its final result (up to ``task_timeout``), each poll
        signed with the warrant that created it.

        MCP Warrant Transport:
            With ``inject_warrant=True``, the current warrant and PoP signature
            are sent via ``params._meta.tenuo`` (the MCP spec extension point).
            With ``inject_warrant="argument"``, they are sent via the reserved
            ``arguments._tenuo`` key for gateways that strip ``_meta``.
            If ``approvals`` are provided, they are serialized into
            the selected envelope so the server can satisfy any approval gate.

        Args:
            tool_name: Name of the MCP tool to call
            arguments: Tool arguments
            warrant_context: If True, authorize locally before sending
            inject_warrant: Override the client's injection setting. Use
                ``True`` for ``_meta``, ``"argument"`` for ``_tenuo``, or
                ``False`` to disable injection (default: None, inherit client).
            approvals: Pre-obtained SignedApproval objects to forward to the server
                through the selected warrant carrier. Required when the tool is
                approval-gate-protected and the server performs Tenuo verification.
            timeout: Maximum seconds to wait for the server response (default: 30).
                Raises ``asyncio.TimeoutError`` if exceeded.
            raise_on_tool_error: If True (default), a server response with
                ``isError=True`` raises :class:`~tenuo.exceptions.MCPToolCallError`
                with a safe message and optional ``structuredContent`` (e.g.
                Tenuo denial metadata). If False, returns ``content`` as for
                success (legacy; callers must inspect the raw MCP session).

        Returns:
            Tool result content blocks from the MCP server (success path).

        Raises:
            ConfigurationError: If Tenuo not configured and warrant_context=True
            ConstraintViolation: If arguments don't satisfy warrant constraints
            ExpiredError: If the active warrant has expired before the call
            MCPToolCallError: If the server returns ``isError=True`` and
                ``raise_on_tool_error`` is True
            asyncio.TimeoutError: If the server does not respond within timeout
        """
        if self.session is None:
            raise RuntimeError(
                "Not connected to MCP server. "
                "Use 'async with SecureMCPClient(...) as client:' or call await client.connect() first."
            )

        should_inject = self.inject_warrant if inject_warrant is None else inject_warrant
        injection_mode = _warrant_injection_mode(should_inject)
        if injection_mode == "argument" and "_tenuo" in arguments:
            raise ValueError(
                "'_tenuo' is reserved for Tenuo warrant transport; "
                "remove it from tool arguments"
            )

        # Pre-flight expiry check — fail fast before touching the network
        _active_warrant = warrant_scope()
        if _active_warrant is not None:
            try:
                if _active_warrant.is_expired():
                    raise ExpiredError("Warrant expired before MCP tool call")
            except AttributeError:
                pass  # is_expired() not available on this warrant type; enforcement will catch it

        # Helper to perform the actual network call with optional injection
        async def _perform_call(args: Dict[str, Any]) -> Any:
            call_args = args.copy()
            meta_payload: Optional[Dict[str, Any]] = None
            # The authority a task created by this call is signed with.
            task_chain: Optional[List[Any]] = None
            task_key: Any = None

            if injection_mode != "none":
                warrant = warrant_scope()
                keypair = key_scope()

                if warrant is not None and keypair is not None:
                    # The core writes the envelope. Argument JSON is the
                    # translation of this dict; nulls stay in that text.
                    from ..decorators import chain_scope as _chain_scope
                    from tenuo_core import sign_meta

                    _parents = _chain_scope()
                    chain = list(_parents) + [warrant] if _parents else [warrant]
                    tenuo_meta = sign_meta(
                        chain,
                        keypair,
                        tool_name,
                        argument_json(args),
                        int(time.time()),
                        approvals or None,
                    )
                    if injection_mode == "argument":
                        call_args["_tenuo"] = tenuo_meta
                    else:
                        meta_payload = {"tenuo": tenuo_meta}
                    task_chain, task_key = chain, keypair

            if self.session is None:
                raise RuntimeError("Not connected to MCP server. Call connect() first.")

            task_created = False
            response: Any
            for attempt in range(2):
                try:
                    if self.tasks:
                        response = await asyncio.wait_for(
                            # MCP SDK 2.x only (tasks=True requires it).
                            self.session.call_tool(  # type: ignore[call-arg, unused-ignore]
                                tool_name,
                                call_args,
                                meta=meta_payload,  # type: ignore[arg-type, unused-ignore]
                                allow_claimed=True,
                            ),
                            timeout=timeout,
                        )
                    else:
                        response = await asyncio.wait_for(
                            # The compatibility helper uses the public call on
                            # modern SDKs and a wire request on the 1.9.4 floor.
                            call_tool_with_meta(
                                self.session, tool_name, call_args, meta_payload
                            ),
                            timeout=timeout,
                        )
                    if self.tasks:
                        from ._tasks_client import CreateTaskResult, TenuoTask

                        if isinstance(response, CreateTaskResult):
                            task_created = True
                            task = TenuoTask(
                                self.session,
                                tool_name,
                                response,
                                chain=task_chain,
                                key=task_key,
                                timeout=timeout,
                            )
                            if _as_task:
                                return task
                            response = await task.result(self.task_timeout)
                        elif _as_task:
                            raise MCPToolCallError(
                                f"Tool '{tool_name}' did not run as a task; the server "
                                "returned its result directly.",
                                tool_name=tool_name,
                            )
                    if call_tool_result_is_error(response):
                        raw_content = getattr(response, "content", None)
                        structured = call_tool_result_structured_content(response)
                        _tenuo_code = _extract_tenuo_error_code(structured)
                        if _tenuo_code == -32002:
                            from .server import MCPApprovalRequired
                            _msg = _safe_mcp_tool_error_message(raw_content, tool_name)
                            _tenuo_block = (structured or {}).get("tenuo") or {}
                            _rh = _tenuo_block.get("request_hash") if isinstance(_tenuo_block, dict) else None
                            _got = _tenuo_block.get("got") if isinstance(_tenuo_block, dict) else None
                            _need = _tenuo_block.get("need") if isinstance(_tenuo_block, dict) else None
                            raise MCPApprovalRequired(
                                tool_name=tool_name,
                                message=_msg,
                                raw_error=structured,
                                request_hash=_rh,
                                got=_got if isinstance(_got, int) else None,
                                need=_need if isinstance(_need, int) else None,
                            )
                        if raise_on_tool_error:
                            raise MCPToolCallError(
                                _safe_mcp_tool_error_message(raw_content, tool_name),
                                tool_name=tool_name,
                                content=list(raw_content) if raw_content is not None else [],
                                structured_content=structured,
                            )
                        return raw_content
                    return response.content
                except asyncio.TimeoutError:
                    raise
                except Exception as exc:
                    # Never re-send a call that already started a task.
                    if attempt == 0 and not task_created and self._is_connection_error(exc):
                        logger.warning(
                            "MCP connection lost during call to '%s'; reconnecting...",
                            tool_name,
                        )
                        await self._reconnect()
                        continue
                    raise

        # Authorize locally if warrant context is enabled
        if warrant_context:
            from ..runtime import get_runtime

            runtime = get_runtime()
            if not is_configured() and runtime is None:
                raise ConfigurationError("Tenuo not configured. Supply a Runtime or call configure() first")

            from ..bound_warrant import BoundWarrant
            from ..config import resolve_trusted_roots
            from ..decorators import chain_scope

            w = warrant_scope()
            k = key_scope()
            if w is None or k is None:
                raise ConfigurationError(
                    "warrant_context=True requires an active warrant and key scope. "
                    "Use `with warrant_scope(w), key_scope(k):` or set warrant_context=False."
                )
            bw = BoundWarrant(w, k)
            pop_args = signed_arguments(arguments)
            constraint_args = _constraint_view(pop_args)
            if self.compiled_config:
                try:
                    extracted = self.compiled_config.extract_constraints(
                        tool_name, arguments
                    )
                    constraint_args = _constraint_view(pop_args, dict(extracted.constraints))
                except Exception:
                    logger.warning(
                        "Constraint extraction failed for '%s'; falling back to raw arguments",
                        tool_name,
                        exc_info=True,
                    )
            result = await enforce_tool_call_async(
                tool_name=tool_name,
                tool_args=arguments,
                pop_args=pop_args,
                constraint_args=constraint_args,
                bound_warrant=bw,
                trusted_roots=list(runtime.trusted_roots) if runtime is not None else resolve_trusted_roots(),
                warrant_chain=chain_scope(),
                approval_handler=self._approval_handler,
                approvals=approvals,
                # With the warrant sent, the server is the enforcement point
                # that consumes. Without it, this check is the only one.
                consumption_store=False if injection_mode != "none" else None,
                defaults=self._tool_defaults(tool_name, pop_args),
            )
            if self._control_plane is not None:
                try:
                    self._control_plane.emit_for_enforcement(result, chain_result=result.chain_result)
                except Exception:
                    logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)
            if not result.allowed:
                _raise_for_denial(result, tool_name)
            logger.info(
                "MCP tool authorised: %s (warrant=%s)",
                tool_name,
                getattr(w, "id", None),
            )
            return await _perform_call(arguments)
        else:
            # Call without local authorization (but still with optional injection)
            return await _perform_call(arguments)

    async def call_tool_task(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        warrant_context: bool = True,
        inject_warrant: Optional[WarrantInjection] = None,
        approvals: Optional[List] = None,
        timeout: float = 30.0,
    ) -> Any:
        """Call a tool as an MCP task and return a :class:`~tenuo.mcp.TenuoTask`.

        Requires ``tasks=True`` on the client. Authorization is the same as
        :meth:`call_tool`. The handle's ``status``/``update``/``cancel``/
        ``wait``/``result`` sign each ``tasks/*`` request with the warrant
        chain and key active for this call. Raises
        :class:`~tenuo.exceptions.MCPToolCallError` if the server runs the
        call directly instead.
        """
        if not self.tasks:
            raise ConfigurationError("call_tool_task requires SecureMCPClient(tasks=True)")
        return await self.call_tool(
            tool_name,
            arguments,
            warrant_context=warrant_context,
            inject_warrant=inject_warrant,
            approvals=approvals,
            timeout=timeout,
            _as_task=True,
        )

    def create_protected_tool(self, mcp_tool: MCPTool) -> Callable:
        """
        Create a protected Python function wrapper for an MCP tool.

        Args:
            mcp_tool: MCP Tool object

        Returns:
            Protected async function that calls MCP with Tenuo authorization
        """
        tool_name = mcp_tool.name

        # Extract allowed keys from JSON Schema to prevent "Shadow Parameter" attacks.
        # When the schema declares properties we fail-closed: if a key isn't in
        # the schema it doesn't get sent to the server.  When the schema is
        # absent or has no properties we forward all args — stripping everything
        # would silently break tools that don't publish a schema.
        input_schema = tool_input_schema(mcp_tool)
        properties = input_schema.get("properties", {})
        allowed_keys: Optional[set] = set(properties.keys()) if properties else None

        def _extract_constraint_args(**kwargs):
            # Strip _approvals — it is a Tenuo transport kwarg, not a tool argument.
            # Passing SignedApproval objects to extract_constraints would fail JSON
            # serialization and is not part of the constraint schema.
            tool_kwargs = {k: v for k, v in kwargs.items() if k != "_approvals"}
            if self.compiled_config:
                # Apply defaults and extraction rules from config
                # We do NOT suppress exceptions here (Fail Closed).
                # If extraction fails, it means the request doesn't match the required configuration.
                result = self.compiled_config.extract_constraints(tool_name, tool_kwargs)
                return _constraint_view(tool_kwargs, dict(result.constraints))
            return _constraint_view(tool_kwargs)

        async def protected_tool(**kwargs):
            """Protected MCP tool wrapper."""
            from ..bound_warrant import BoundWarrant
            from ..config import resolve_trusted_roots

            _approvals = kwargs.pop("_approvals", None)

            constraint_args = _extract_constraint_args(**kwargs)
            pop_args = signed_arguments(
                {k: v for k, v in kwargs.items() if k != "_approvals"}
            )

            w = warrant_scope()
            k = key_scope()
            if w is not None and k is not None:
                bw = BoundWarrant(w, k)
                result = await enforce_tool_call_async(
                    tool_name=tool_name,
                    tool_args=kwargs,
                    pop_args=pop_args,
                    constraint_args=constraint_args,
                    bound_warrant=bw,
                    trusted_roots=resolve_trusted_roots(),
                    approval_handler=self._approval_handler,
                    approvals=_approvals,
                    # The call below skips local checks, so this is the local
                    # enforcement point unless the warrant goes to the server.
                    consumption_store=(
                        False if _warrant_injection_mode(self.inject_warrant) != "none" else None
                    ),
                    defaults=self._checked_names(tool_name, schema_defaults(input_schema, pop_args)),
                )
                if self._control_plane is not None:
                    try:
                        self._control_plane.emit_for_enforcement(result, chain_result=result.chain_result)
                    except Exception:
                        logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)
                if not result.allowed:
                    _raise_for_denial(result, tool_name)
                logger.info(
                    "MCP tool authorised: %s (warrant=%s)",
                    tool_name,
                    getattr(w, "id", None),
                )
            elif w is not None or k is not None:
                raise ConfigurationError(
                    f"Incomplete authorization context for MCP tool '{tool_name}': "
                    f"warrant={'set' if w is not None else 'missing'}, "
                    f"signing_key={'set' if k is not None else 'missing'}. "
                    f"Both must be provided via warrant_scope/key_scope."
                )
            elif not is_configured():
                raise ConfigurationError(
                    "Tenuo not configured. Call configure() before using "
                    f"protected MCP tool '{tool_name}'."
                )
            elif allow_passthrough():
                logger.warning(
                    "PASSTHROUGH: MCP tool '%s' executed without authorization context (no warrant/key in scope)",
                    tool_name,
                )
            else:
                raise ConfigurationError(
                    f"No authorization context for MCP tool '{tool_name}': "
                    "no warrant or signing key in scope. Wrap the call in "
                    "`mint(...)`/`grant(...)` or `with warrant_scope(w), key_scope(k):`."
                )

            if allowed_keys is not None:
                filtered_args = {k: v for k, v in kwargs.items() if k in allowed_keys}
            else:
                filtered_args = dict(kwargs)

            return await self.call_tool(
                tool_name,
                filtered_args,
                warrant_context=False,
                inject_warrant=self.inject_warrant,
                approvals=_approvals,
            )

        # Set function metadata
        protected_tool.__name__ = tool_name
        protected_tool.__doc__ = mcp_tool.description or f"MCP tool: {tool_name}"

        return protected_tool


@asynccontextmanager
async def discover_and_protect(
    command: Optional[str] = None,
    args: Optional[List[str]] = None,
    env: Optional[Dict[str, str]] = None,
    config_path: Optional[str] = None,
    url: Optional[str] = None,
    transport: Literal["stdio", "sse", "http"] = "stdio",
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 30.0,
    sse_read_timeout: float = 300.0,
    auth: Optional[Any] = None,
    inject_warrant: WarrantInjection = False,
):  # type: ignore[misc]
    """
    Discover MCP tools and return protected wrappers.

    Convenience context manager for one-liner tool discovery.
    Supports all three transports: stdio, SSE, and StreamableHTTP.

    Stdio:
        async with discover_and_protect("python", ["server.py"]) as tools:
            async with mint(Capability("read_file", path=Pattern("/data/*"))):
                result = await tools["read_file"](path="/data/file.txt")

    HTTP (SSE or StreamableHTTP):
        async with discover_and_protect(
            url="https://mcp.example.com/mcp",
            transport="http",
            inject_warrant=True,
        ) as tools:
            async with mint(Capability("search")):
                result = await tools["search"](query="tenuo")

    Gateways that discard MCP ``_meta`` can use
    ``inject_warrant="argument"`` instead.
    """
    async with SecureMCPClient(
        command=command,
        args=args,
        env=env,
        config_path=config_path,
        inject_warrant=inject_warrant,
        url=url,
        transport=transport,
        headers=headers,
        timeout=timeout,
        sse_read_timeout=sse_read_timeout,
        auth=auth,
    ) as client:
        yield client.tools
