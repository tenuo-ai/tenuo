"""
Tenuo LangChain Integration

Primary API:
    guard_tools()  - Wrap tools (you manage mint/grant context)
    guard_agent()  - Wrap entire executor (built-in context)
    guard()        - Unified smart wrapper (auto-detects type)

Example:
    from tenuo import configure, mint_sync, SigningKey, Capability, Pattern
    from tenuo.langchain import guard_tools, guard_agent

    kp = SigningKey.generate()
    configure(issuer_key=kp, dev_mode=True)

    # Option 1: Wrap tools (manage context yourself)
    tools = guard_tools([search_tool, file_tool])
    with mint_sync(Capability("search")):
        result = executor.invoke({"input": "search"})

    # Option 2: Wrap entire agent (built-in context)
    protected = guard_agent(
        executor,
        issuer_key=kp,
        capabilities=[Capability("search")],
    )
    result = protected.invoke({"input": "search"})  # No context needed!

For multi-agent graphs with automatic delegation, see tenuo.langgraph.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import logging
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from .bound_warrant import BoundWarrant

# Check version compatibility on import (warns, doesn't fail)
from tenuo._version_compat import check_langchain_compat  # noqa: E402

from ._enforcement import enforce_tool_call, enforce_tool_call_async, split_presented_warrant
from .audit import audit_logger, log_authorization_success
from .config import allow_passthrough, resolve_trusted_roots
from .decorators import chain_scope, get_allowed_tools_context, key_scope, warrant_scope
from .exceptions import (
    ConfigurationError,
    ConstraintViolation,
    ExpiredError,
    InsufficientApprovals,
    SignatureInvalid,
    ToolNotAuthorized,
)
from .schemas import TOOL_SCHEMAS, ToolSchema, _get_tool_name


check_langchain_compat()

# Optional LangChain import
try:
    from langchain_core.tools import BaseTool, StructuredTool
    from pydantic import BaseModel

    LANGCHAIN_AVAILABLE = True
except (ImportError, TypeError):
    LANGCHAIN_AVAILABLE = False
    BaseTool = object  # type: ignore
    StructuredTool = object  # type: ignore
    BaseModel = object  # type: ignore

# Module logger
logger = logging.getLogger("tenuo.langchain")


def _agent_executor_classes() -> List[type]:
    """AgentExecutor classes that are importable, preferred first.

    LangChain 1.x moved ``AgentExecutor`` to the ``langchain-classic`` package;
    0.x ships it as ``langchain.agents.AgentExecutor``. Both may be installed.
    """
    classes: List[type] = []
    try:
        from langchain_classic.agents import AgentExecutor as _Classic  # type: ignore[import-not-found]

        classes.append(_Classic)
    except ImportError:
        pass
    try:
        from langchain.agents import AgentExecutor as _Legacy  # type: ignore[import-not-found,attr-defined]

        if _Legacy not in classes:
            classes.append(_Legacy)
    except ImportError:
        pass
    return classes


_AGENT_EXECUTOR_MISSING = (
    "AgentExecutor is not installed. On LangChain 1.x it lives in the "
    "langchain-classic package (uv pip install langchain-classic). For agents "
    "built with langchain.agents.create_agent, use "
    "create_agent(..., middleware=[tenuo.langgraph.TenuoMiddleware()]) instead."
)


def _is_compiled_graph(obj: Any) -> bool:
    """True for a compiled LangGraph graph, including create_agent() agents."""
    try:
        from langgraph.pregel import Pregel  # type: ignore[import-not-found]
    except ImportError:
        return False
    return isinstance(obj, Pregel)


# =============================================================================
# Core: TenuoTool wrapper
# =============================================================================


class TenuoTool(BaseTool):  # type: ignore[misc]
    """
    LangChain tool wrapper that enforces Tenuo authorization.

    This tool wraps another LangChain tool and checks authorization
    from context before each invocation.

    Attributes:
        wrapped: The original LangChain tool
        strict: If True, require constraints for require_at_least_one tools
    """

    name: str = ""
    description: str = ""
    wrapped: Any = None
    strict: bool = False
    _schemas: Dict[str, ToolSchema] = {}
    _bound_warrant: Optional[Any] = None
    _warrant_chain: Optional[List[Any]] = None

    @classmethod
    def local(cls, tool, *, path=None, warrant, key="agent", **kwargs):
        """Protect a tool using an explicit local warrant file and fresh trust data."""
        from .local_cli.integrations import local_langchain_tool

        return local_langchain_tool(tool, path=path, warrant=warrant, key=key, **kwargs)

    def __init__(
        self,
        wrapped: Any,
        strict: bool = False,
        schemas: Optional[Dict[str, ToolSchema]] = None,
        bound_warrant: Optional[Any] = None,
        trusted_roots: Optional[list] = None,
        approval_handler: Optional[Any] = None,
        approvals: Optional[Any] = None,
        *,
        warrant_chain: Optional[List[Any]] = None,
        **kwargs: Any,
    ):
        """
        Create a TenuoTool wrapper.

        Args:
            wrapped: The LangChain tool to wrap
            strict: Enforce constraints for require_at_least_one tools
            schemas: Tool schemas for risk level checking
            bound_warrant: Explicit BoundWarrant to use (optional, overrides context).
                May also be the whole delegation chain as one token: an encoded
                WarrantStack string or a root-first list of warrants whose last
                element is the leaf. A leaf that is a plain Warrant (always the
                case for a string) is bound at call time with the ``key_scope()``
                signing key, like a context warrant.
            trusted_roots: List of trusted issuer public keys (tenuo_core.PublicKey).
                Warrant issuers are verified against these roots via
                Authorizer.authorize_one() — closes the self-signed trust gap.
                Always supply in production. Emits SecurityWarning when omitted.
            approval_handler: Handler for warrant approval gates (e.g. ``cli_prompt``)
            warrant_chain: Parent warrants of a delegated warrant, root-first and
                excluding the leaf, so the chain verifies back to a trusted root
                without ``chain_scope``. Also applies to a context warrant when no
                ``bound_warrant`` is given. When None, ``chain_scope()`` is used.

        Raises:
            ConfigurationError: If a stack and ``warrant_chain`` are both given,
                or a token does not decode
        """
        bound_warrant, warrant_chain = split_presented_warrant(bound_warrant, warrant_chain)

        # Get tool name and description
        tool_name = _get_tool_name(wrapped)
        tool_desc = getattr(wrapped, "description", f"Protected tool: {tool_name}")

        # Initialize with name and description
        super().__init__(name=tool_name, description=tool_desc, **kwargs)

        # Store wrapped tool and settings
        object.__setattr__(self, "wrapped", wrapped)
        object.__setattr__(self, "strict", strict)
        object.__setattr__(self, "_schemas", schemas or TOOL_SCHEMAS)
        object.__setattr__(self, "_bound_warrant", bound_warrant)
        object.__setattr__(self, "_warrant_chain", warrant_chain)
        object.__setattr__(self, "_trusted_roots", trusted_roots)
        object.__setattr__(self, "_approval_handler", approval_handler)
        object.__setattr__(self, "_approvals", approvals)

        from .control_plane import get_or_create
        object.__setattr__(self, "_control_plane", get_or_create())

        # Copy args_schema if present
        if hasattr(wrapped, "args_schema"):
            object.__setattr__(self, "args_schema", wrapped.args_schema)

    def _resolve_bound_warrant(self, tool_input: Optional[Dict[str, Any]] = None) -> BoundWarrant | None:
        """Resolve a BoundWarrant from explicit binding, context, or key scope.

        Raises ToolNotAuthorized if no warrant is available, unless passthrough
        is on or observe mode records the call and lets it run (returns None).
        """
        from .bound_warrant import BoundWarrant as _BoundWarrant

        bound_warrant = getattr(self, "_bound_warrant", None)
        if bound_warrant is not None:
            from tenuo_core import Warrant as _Warrant

            if not isinstance(bound_warrant, _Warrant):
                return bound_warrant
            # A plain Warrant leaf (e.g. from a WarrantStack token) binds to
            # the holder key in scope, the same as a context warrant.
            signing_key = key_scope()
            if signing_key is None:
                if self._observe_unauthorized(
                    "no signing key in scope to bind the explicit warrant",
                    tool_input,
                ):
                    return None  # type: ignore[return-value]
                raise ConfigurationError(
                    f"Tool '{self.name}' was given an unbound warrant; bind it with "
                    "warrant.bind(key) or run inside key_scope(key)."
                )
            return bound_warrant.bind(signing_key)

        warrant = warrant_scope()
        if warrant is None:
            if allow_passthrough():
                logger.warning(f"PASSTHROUGH: Tool '{self.name}' executed without warrant")
                return None  # type: ignore[return-value]
            if self._observe_unauthorized("no warrant in scope", tool_input):
                return None  # type: ignore[return-value]
            raise ToolNotAuthorized(tool=self.name)

        if isinstance(warrant, _BoundWarrant):
            return warrant

        signing_key = key_scope()
        if signing_key:
            return warrant.bind(signing_key)

        if self._observe_unauthorized("no signing key in scope to bind the warrant", tool_input):
            return None  # type: ignore[return-value]
        raise ToolNotAuthorized(tool=self.name)

    def _observe_unauthorized(self, reason: str, tool_input: Optional[Dict[str, Any]]) -> bool:
        """Observe mode: record a call with no usable warrant and let it run.

        Returns False in enforce mode, so the caller raises as before.
        """
        from ._enforcement import EnforcementResult, _apply_observe_mode
        from .config import should_block_violation

        if should_block_violation():
            return False
        result = _apply_observe_mode(
            EnforcementResult(
                allowed=False,
                tool=self.name,
                arguments=dict(tool_input or {}),
                denial_reason=reason,
                error_type="tool_not_authorized",
            )
        )
        _cp = getattr(self, "_control_plane", None)
        if _cp is not None:
            try:
                _cp.emit_for_enforcement(result)
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", self.name, exc_info=True)
        return True

    def _tool_defaults(self, tool_input: Dict[str, Any]) -> Dict[str, Any]:
        """Values the wrapped tool will use for arguments this call leaves out.

        Recent LangChain fills them in before this check; older releases do not.
        """
        from ._defaults import tool_defaults

        return tool_defaults(self.wrapped, tool_input)

    def _run_enforcement(self, tool_input: Dict[str, Any], bound_warrant: "BoundWarrant") -> None:
        """Run enforce_tool_call and handle the result (sync)."""
        result = enforce_tool_call(
            tool_name=self.name,
            tool_args=tool_input,
            bound_warrant=bound_warrant,
            allowed_tools=get_allowed_tools_context(),
            schemas=self._schemas,
            require_constraints=self.strict,
            trusted_roots=self._enforcement_roots(),
            approval_handler=getattr(self, "_approval_handler", None),
            approvals=getattr(self, "_approvals", None),
            warrant_chain=self._presented_parents(),
            defaults=self._tool_defaults(tool_input),
        )
        self._emit_and_check(result, bound_warrant, tool_input)

    async def _run_enforcement_async(self, tool_input: Dict[str, Any], bound_warrant: "BoundWarrant") -> None:
        """Run enforce_tool_call_async and handle the result (async)."""
        result = await enforce_tool_call_async(
            tool_name=self.name,
            tool_args=tool_input,
            bound_warrant=bound_warrant,
            allowed_tools=get_allowed_tools_context(),
            schemas=self._schemas,
            require_constraints=self.strict,
            trusted_roots=self._enforcement_roots(),
            approval_handler=getattr(self, "_approval_handler", None),
            approvals=getattr(self, "_approvals", None),
            warrant_chain=self._presented_parents(),
            defaults=self._tool_defaults(tool_input),
        )
        self._emit_and_check(result, bound_warrant, tool_input)

    def _enforcement_roots(self) -> Optional[List[Any]]:
        """Trusted roots for this call: the tool's own, else the configured ones."""
        return resolve_trusted_roots(getattr(self, "_trusted_roots", None))

    def _presented_parents(self) -> Optional[List[Any]]:
        """Parents for enforcement: the explicit warrant_chain, else chain_scope()."""
        explicit = getattr(self, "_warrant_chain", None)
        return explicit if explicit is not None else chain_scope()

    def _emit_and_check(self, result: Any, bound_warrant: Any, tool_input: Dict[str, Any]) -> None:
        """Emit control plane event and raise on denial."""
        _cp = getattr(self, "_control_plane", None)
        if _cp is not None:
            try:
                _cp.emit_for_enforcement(result, chain_result=result.chain_result)
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", self.name, exc_info=True)

        if not result.allowed:
            result.raise_if_denied()

        if getattr(result, "observed", False):
            audit_logger.authorization_failure(
                getattr(bound_warrant, "id", None),
                self.name,
                tool_input,
                result.denial_reason or "authorization denied",
            )
        else:
            log_authorization_success(str(getattr(bound_warrant, "id", "")), self.name, tool_input)

    def _check_authorization(self, tool_input: Dict[str, Any]) -> None:
        """Synchronous authorization check before tool execution."""
        bw = self._resolve_bound_warrant(tool_input)
        if bw is None:
            return  # passthrough or observe mode
        try:
            self._run_enforcement(tool_input, bw)
        except (
            ToolNotAuthorized,
            ConstraintViolation,
            ConfigurationError,
            InsufficientApprovals,
            ExpiredError,
            SignatureInvalid,
        ):
            raise
        except Exception as e:
            from .approval import ApprovalDenied, ApprovalRequired, ApprovalVerificationError
            if isinstance(e, (ApprovalRequired, ApprovalDenied, ApprovalVerificationError)):
                raise
            raise ConstraintViolation(
                field="unknown",
                reason=f"Authorization error: {str(e)}",
                value=None,
            ) from e

    async def _acheck_authorization(self, tool_input: Dict[str, Any]) -> None:
        """Asynchronous authorization check — uses enforce_tool_call_async."""
        bw = self._resolve_bound_warrant(tool_input)
        if bw is None:
            return  # passthrough or observe mode
        try:
            await self._run_enforcement_async(tool_input, bw)
        except (
            ToolNotAuthorized,
            ConstraintViolation,
            ConfigurationError,
            InsufficientApprovals,
            ExpiredError,
            SignatureInvalid,
        ):
            raise
        except Exception as e:
            from .approval import ApprovalDenied, ApprovalRequired, ApprovalVerificationError
            if isinstance(e, (ApprovalRequired, ApprovalDenied, ApprovalVerificationError)):
                raise
            raise ConstraintViolation(
                field="unknown",
                reason=f"Authorization error: {str(e)}",
                value=None,
            ) from e

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        """Synchronous tool execution with authorization."""
        tool_input = self._build_tool_input(args, kwargs)
        self._check_authorization(tool_input)

        # Prefer func over _run for @tool decorated functions
        if hasattr(self.wrapped, "func") and self.wrapped.func is not None:
            return self.wrapped.func(*args, **kwargs)
        elif hasattr(self.wrapped, "_run"):
            # Pass through config if present in kwargs
            return self.wrapped._run(*args, **kwargs)
        else:
            return self.wrapped(*args, **kwargs)

    async def _arun(self, *args: Any, **kwargs: Any) -> Any:
        """Asynchronous tool execution with authorization."""
        tool_input = self._build_tool_input(args, kwargs)
        await self._acheck_authorization(tool_input)

        if hasattr(self.wrapped, "coroutine") and self.wrapped.coroutine is not None:
            return await self.wrapped.coroutine(*args, **kwargs)
        elif hasattr(self.wrapped, "func") and self.wrapped.func is not None:
            result = self.wrapped.func(*args, **kwargs)
            if asyncio.iscoroutine(result):
                return await result
            return result
        elif hasattr(self.wrapped, "_arun"):
            return await self.wrapped._arun(*args, **kwargs)
        elif hasattr(self.wrapped, "_run"):
            loop = asyncio.get_running_loop()
            # Run in a copy of this context so the tool sees what enforcement
            # set here (e.g. tenuo.current_idempotency_key()).
            ctx = contextvars.copy_context()
            return await loop.run_in_executor(
                None, lambda: ctx.run(self.wrapped._run, *args, **kwargs)
            )
        else:
            result = self.wrapped(*args, **kwargs)
            if asyncio.iscoroutine(result):
                return await result
            return result

    def _build_tool_input(self, args: tuple, kwargs: dict) -> Dict[str, Any]:
        """Build tool input dict from args and kwargs."""
        tool_input = dict(kwargs)

        # Try to get parameter names from wrapped tool
        if hasattr(self.wrapped, "func"):
            func = self.wrapped.func
        elif hasattr(self.wrapped, "_run"):
            func = self.wrapped._run
        elif callable(self.wrapped):
            func = self.wrapped
        else:
            return tool_input

        try:
            sig = inspect.signature(func)
            params = list(sig.parameters.keys())
            # Skip 'self' if present
            if params and params[0] == "self":
                params = params[1:]
            for i, arg in enumerate(args):
                if i < len(params):
                    tool_input[params[i]] = arg
        except (ValueError, TypeError):
            pass

        return tool_input


# =============================================================================
# DX: guard_tools() - Wrap tools with authorization
# =============================================================================


def guard_tools(
    tools: List[Any],
    *,
    issuer_key: Optional[Any] = None,
    strict: bool = False,
    warn_on_missing_warrant: bool = True,
    schemas: Optional[Dict[str, ToolSchema]] = None,
) -> List[Any]:
    """
    Wrap LangChain tools with Tenuo authorization.

    This wraps individual tools with protection. Use `guard_agent()` to wrap
    an entire AgentExecutor with built-in authorization context.

    Args:
        tools: List of LangChain BaseTool objects to protect
        issuer_key: SigningKey for issuing warrants (enables dev_mode if provided)
        strict: If True, fail on any missing warrant (default: False)
        warn_on_missing_warrant: If True, log warnings for unprotected calls (default: True)
        schemas: Optional custom tool schemas for risk level checking

    Returns:
        List of protected TenuoTool objects

    Example:
        from tenuo import SigningKey, mint_sync, Capability
        from tenuo.langchain import guard_tools
        from langchain.agents import create_openai_tools_agent, AgentExecutor

        # Wrap tools with protection
        key = SigningKey.generate()
        protected = guard_tools([search, calculator], issuer_key=key)

        # Create agent as normal
        agent = create_openai_tools_agent(llm, protected, prompt)
        executor = AgentExecutor(agent=agent, tools=protected)

        # Run with authorization context
        with mint_sync(Capability("search"), Capability("calculator")):
            result = executor.invoke({"input": "What is 2+2?"})

    See Also:
        guard_agent: Wraps entire executor with built-in authorization
    """
    if not LANGCHAIN_AVAILABLE:
        raise ImportError("LangChain is required for guard_tools(). Install with: uv pip install langchain-core")

    if issuer_key is not None:
        from .config import configure, is_configured

        if not is_configured():
            configure(
                issuer_key=issuer_key,
                dev_mode=True,  # Auto-enable dev mode for one-liner usage
                strict_mode=strict,
                warn_on_missing_warrant=warn_on_missing_warrant,
            )
        else:
            from .config import get_config

            config = get_config()
            if config:
                object.__setattr__(config, "strict_mode", strict)
                object.__setattr__(config, "warn_on_missing_warrant", warn_on_missing_warrant)

    merged_schemas = {**TOOL_SCHEMAS, **(schemas or {})}
    return [TenuoTool(t, strict=strict, schemas=merged_schemas) for t in tools]


# =============================================================================
# Unified guard() - Smart Type Detection
# =============================================================================


def guard(
    tools: List[Any],
    bound: Optional[Any] = None,
    *,
    strict: bool = False,
    approval_handler: Optional[Any] = None,
    approvals: Optional[Any] = None,
    warrant_chain: Optional[List[Any]] = None,
) -> List[Any]:
    """
    Guard tools with Tenuo authorization (unified API).

    Smart-detects input type and returns TenuoTool wrappers.

    Args:
        tools: List of tools (functions or BaseTools)
        bound: Optional BoundWarrant for explicit auth.
               If None, uses context. May also be the whole delegation chain
               as a WarrantStack string or root-first list (see TenuoTool).
        strict: Require constraints for critical tools
        approval_handler: Handler for warrant approval gates
        warrant_chain: Parent warrants of a delegated warrant, root-first and
               excluding the leaf

    Returns:
        List of guarded TenuoTool wrappers

    Example:
        # Context-based:
        tools = guard([search, calculator])
        with mint_sync(Capability("search")):
            agent.invoke(...)

        # Explicit bound warrant:
        bound = warrant.bind(key)
        tools = guard([search, calculator], bound)

        # Delegated warrant with its parents:
        tools = guard([search], leaf.bind(key), warrant_chain=[root])
    """
    # Split once, before the empty-tools shortcut, so a malformed or empty
    # chain always fails here rather than per tool (or not at all).
    bound, warrant_chain = split_presented_warrant(bound, warrant_chain)
    if not tools:
        return []
    return [
        TenuoTool(
            t, strict=strict, bound_warrant=bound,
            approval_handler=approval_handler,
            approvals=approvals,
            warrant_chain=warrant_chain,
        )
        for t in tools
    ]


# =============================================================================
# DX: guard_agent() - Wrap entire agent with authorization
# =============================================================================


def guard_agent(
    agent_or_executor: Any,
    *,
    issuer_key: Optional[Any] = None,
    capabilities: Optional[List[Any]] = None,
    strict: bool = False,
    warn_on_missing: bool = True,
) -> Any:
    """
    Wrap an entire LangChain agent/executor with Tenuo authorization.

    This is the ultimate one-liner for LangChain users. It:
    1. Configures Tenuo (if key provided)
    2. Extracts and wraps all tools from the agent
    3. Creates a new executor with protected tools
    4. Optionally scopes to specific capabilities (built-in context)

    Args:
        agent_or_executor: An ``AgentExecutor`` (``langchain_classic.agents``
            on LangChain 1.x, ``langchain.agents`` on 0.x)
        issuer_key: SigningKey for issuing warrants (optional, auto dev_mode)
        capabilities: List of Capability objects to scope the agent to (optional)
        strict: If True, require constraints for critical tools
        warn_on_missing: If True, log warnings for missing warrants

    Returns:
        A wrapped executor whose tool calls all go through TenuoTool

    Raises:
        ConfigurationError: If the agent is not an AgentExecutor, including a
            ``create_agent()`` graph (use ``TenuoMiddleware``), so an agent is
            never returned looking protected while its original tools run.
        ImportError: If AgentExecutor is not installed.

    Example:
        from tenuo.langchain import guard_agent
        from tenuo import SigningKey, Capability, Pattern
        from langchain.agents import create_openai_tools_agent, AgentExecutor

        # Create your agent as normal
        agent = create_openai_tools_agent(llm, tools, prompt)
        executor = AgentExecutor(agent=agent, tools=tools)

        # One line to add Tenuo protection
        key = SigningKey.generate()
        protected = guard_agent(
            executor,
            issuer_key=key,
            capabilities=[
                Capability("search"),
                Capability("read_file", path=Pattern("/data/*")),
            ],
        )

        # Now run - authorization is automatic!
        result = protected.invoke({"input": "Search for reports"})

        # Or use context managers for dynamic scoping
        from tenuo import mint
        async with mint(Capability("calculator")) as w:
            result = protected.invoke({"input": "What is 2+2?"})

    See Also:
        guard_tools: Wraps individual tools (you manage context)

    Advanced: Wrapping LangGraph agents
        For ``create_agent()`` agents, pass ``middleware=[TenuoMiddleware()]``.
        For StateGraph agents, use tenuo.langgraph.TenuoToolNode instead.
    """
    if not LANGCHAIN_AVAILABLE:
        raise ImportError("LangChain is required for guard_agent(). Install with: uv pip install langchain-core")

    # Refuse anything we cannot rebuild around the guarded tools
    executor_cls = _matching_agent_executor(agent_or_executor)

    # Configure if key provided
    if issuer_key is not None:
        from .config import configure, is_configured

        if not is_configured():
            configure(
                issuer_key=issuer_key,
                dev_mode=True,
                allow_self_signed=True,
                strict_mode=strict,
                warn_on_missing_warrant=warn_on_missing,
            )

    # Wrap tools
    protected_tools = [TenuoTool(t, strict=strict) for t in agent_or_executor.tools]

    # Rebuild the executor so it can only dispatch to the protected tools
    return _TenuoAgentExecutor(
        agent=agent_or_executor.agent,
        tools=protected_tools,
        capabilities=capabilities,
        executor_cls=executor_cls,
        # Copy settings from original
        verbose=getattr(agent_or_executor, "verbose", False),
        max_iterations=getattr(agent_or_executor, "max_iterations", 15),
        handle_parsing_errors=getattr(agent_or_executor, "handle_parsing_errors", True),
    )


def _matching_agent_executor(agent_or_executor: Any) -> type:
    """The AgentExecutor class ``agent_or_executor`` is an instance of.

    Raises instead of returning a wrapper that cannot route tool calls through
    TenuoTool: such a wrapper would report protected tools while the agent
    keeps running its original ones.
    """
    if _is_compiled_graph(agent_or_executor):
        raise ConfigurationError(
            "guard_agent() cannot add authorization to a compiled LangGraph graph "
            "such as a create_agent() agent. Pass "
            "middleware=[tenuo.langgraph.TenuoMiddleware()] to create_agent(), or "
            "use tenuo.langgraph.TenuoToolNode in a StateGraph."
        )
    classes = _agent_executor_classes()
    for cls in classes:
        if isinstance(agent_or_executor, cls):
            return cls
    if not classes:
        raise ImportError(_AGENT_EXECUTOR_MISSING)
    raise ConfigurationError(
        f"guard_agent() expects an AgentExecutor, got {type(agent_or_executor).__name__}. "
        "Wrap the tools with guard_tools() or guard() before building the agent."
    )


class _TenuoAgentExecutor:
    """
    Wrapper around AgentExecutor that sets up Tenuo context.

    This allows capabilities to be set once at agent creation time,
    then automatically applied on each invocation.
    """

    def __init__(
        self,
        agent: Any,
        tools: List[Any],
        capabilities: Optional[List[Any]] = None,
        executor_cls: Optional[type] = None,
        **kwargs: Any,
    ):
        if executor_cls is None:
            classes = _agent_executor_classes()
            if not classes:
                raise ImportError(_AGENT_EXECUTOR_MISSING)
            executor_cls = classes[0]

        self._inner = executor_cls(agent=agent, tools=tools, **kwargs)
        self._capabilities = capabilities
        self._tools = tools

    @property
    def tools(self) -> List[Any]:
        return self._tools

    def invoke(self, input_data: Any, **kwargs: Any) -> Any:
        """Invoke with Tenuo context."""
        if self._capabilities:
            from .scoped import mint_sync

            with mint_sync(*self._capabilities):
                return self._inner.invoke(input_data, **kwargs)
        else:
            return self._inner.invoke(input_data, **kwargs)

    async def ainvoke(self, input_data: Any, **kwargs: Any) -> Any:
        """Async invoke with Tenuo context."""
        if self._capabilities:
            from .scoped import mint

            async with mint(*self._capabilities):
                return await self._inner.ainvoke(input_data, **kwargs)
        else:
            return await self._inner.ainvoke(input_data, **kwargs)

    def __getattr__(self, name: str) -> Any:
        """Delegate to inner executor."""
        return getattr(self._inner, name)


# =============================================================================
# auto_protect: Zero-config protection with audit mode default
# =============================================================================


def auto_protect(
    agent_or_tools: Any,
    *,
    mode: Optional[str] = None,
    infer_schemas: bool = True,
) -> Any:
    """
    Zero-config protection with sensible defaults.

    If Tenuo is not configured yet, configures a dev setup in observe mode
    (log only, don't block). This lets you deploy without breaking anything,
    then analyze the ``OBSERVE: would deny ...`` logs to learn which
    capabilities you need. If Tenuo is already configured, its mode is kept
    unless you pass ``mode`` explicitly.

    Args:
        agent_or_tools: AgentExecutor, list of tools, or single tool
        mode: "observe" (log only) or "enforce" (block violations); "audit"
            and "permissive" are aliases for "observe". Unknown values raise
            ConfigurationError. Passing a mode sets it process-wide.
        infer_schemas: If True, infer tool schemas from type hints

    Returns:
        Protected version of the input

    Raises:
        ConfigurationError: If ``mode`` is not a known enforcement mode.

    Example:
        # Deploy in observe mode first
        executor = auto_protect(executor)  # Logs would-be denials

        # After analyzing logs, switch to enforce
        executor = auto_protect(executor, mode="enforce")
    """
    from .config import EnforcementMode, configure, get_config, is_configured
    from .exceptions import ConfigurationError
    from .runtime import get_runtime

    enforcement_mode: Optional[EnforcementMode] = None
    if mode is not None:
        try:
            enforcement_mode = EnforcementMode(mode)
        except ValueError:
            raise ConfigurationError(f"Invalid mode {mode!r}: expected 'enforce' or 'observe'") from None

    # A verifier-only setup (trusted_roots, no issuer key) is configured too;
    # never replace its roots with a generated dev key.
    if not (is_configured() or get_config().trusted_roots or get_runtime() is not None):
        from tenuo_core import SigningKey

        configure(
            issuer_key=SigningKey.generate(),
            mode=(enforcement_mode or EnforcementMode.OBSERVE).value,  # type: ignore[arg-type]
            dev_mode=True,
            warn_on_missing_warrant=True,
        )
    elif enforcement_mode is not None:
        # Only an explicit mode changes an existing configuration.
        config = get_config()
        if config.mode != enforcement_mode:
            logger.warning("auto_protect: switching Tenuo to %s mode for the whole process", enforcement_mode.value)
        config.mode = enforcement_mode

    if get_config().mode == EnforcementMode.OBSERVE:
        logger.warning("auto_protect: observe mode is active process-wide; tool calls are logged, not blocked")

    # Mode is process-wide. SDK-owned wrappers are already protected, so a
    # second call only needs the configuration update above; rebuilding them
    # would either discard their capabilities or fail the executor type check.
    if isinstance(agent_or_tools, (_TenuoAgentExecutor, SecureAgentExecutor)):
        return agent_or_tools

    # Detect type and protect. A compiled graph (create_agent) also has
    # .name and .invoke; refuse it rather than wrapping it as a single tool.
    if _is_compiled_graph(agent_or_tools):
        raise ConfigurationError(
            "auto_protect() cannot add authorization to a compiled LangGraph graph "
            "such as a create_agent() agent. Pass "
            "middleware=[tenuo.langgraph.TenuoMiddleware()] to create_agent(), or "
            "call auto_protect() on the tool list before building the agent."
        )
    if hasattr(agent_or_tools, "invoke") and hasattr(agent_or_tools, "tools"):
        # AgentExecutor-like
        return guard_agent(agent_or_tools)
    elif isinstance(agent_or_tools, list):
        # List of tools
        return guard_tools(agent_or_tools)
    elif hasattr(agent_or_tools, "name") and hasattr(agent_or_tools, "invoke"):
        # Single tool
        return guard_tools([agent_or_tools])[0]
    else:
        raise TypeError(
            f"auto_protect expects AgentExecutor, list of tools, or single tool. Got: {type(agent_or_tools).__name__}"
        )


# =============================================================================
# SecureAgentExecutor: Drop-in replacement for AgentExecutor
# =============================================================================


class SecureAgentExecutor:
    """
    Drop-in replacement for LangChain AgentExecutor with Tenuo protection.

    All tools are automatically protected. Use with mint() context.

    Example:
        from tenuo.langchain import SecureAgentExecutor

        executor = SecureAgentExecutor(agent=agent, tools=tools)

        async with mint(Capability("search")):
            result = await executor.ainvoke({"input": "search"})
    """

    def __init__(
        self,
        agent: Any,
        tools: List[Any],
        *,
        strict: bool = False,
        warn_on_missing_warrant: bool = True,
        schemas: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ):
        if not LANGCHAIN_AVAILABLE:
            raise ImportError("LangChain not installed. Run: uv pip install langchain-core")

        if _is_compiled_graph(agent):
            raise ConfigurationError(
                "SecureAgentExecutor cannot protect a compiled LangGraph graph "
                "such as a create_agent() agent because it can execute its own "
                "unguarded tools. Pass middleware=[tenuo.langgraph.TenuoMiddleware()] "
                "to create_agent() instead."
            )

        classes = _agent_executor_classes()
        if not classes:
            raise ImportError(_AGENT_EXECUTOR_MISSING)
        AgentExecutor = classes[0]

        # Wrap tools with Tenuo configuration
        protected_tools = guard_tools(
            tools, strict=strict, warn_on_missing_warrant=warn_on_missing_warrant, schemas=schemas
        )

        # Create underlying executor
        self._executor = AgentExecutor(agent=agent, tools=protected_tools, **kwargs)

    def invoke(self, input_data: Any, **kwargs: Any) -> Any:
        return self._executor.invoke(input_data, **kwargs)

    async def ainvoke(self, input_data: Any, **kwargs: Any) -> Any:
        return await self._executor.ainvoke(input_data, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._executor, name)


__all__ = [
    # Primary API
    "guard",  # Unified smart wrapper
    "guard_tools",  # Wrap tools (you manage context)
    "guard_agent",  # Wrap executor (built-in context)
    "auto_protect",  # Zero-config with observe mode default
    "SecureAgentExecutor",  # Drop-in AgentExecutor replacement
    "TenuoTool",  # LangChain BaseTool wrapper
    # Feature flag
    "LANGCHAIN_AVAILABLE",
]
