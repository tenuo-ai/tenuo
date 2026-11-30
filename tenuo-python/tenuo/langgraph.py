"""
Tenuo LangGraph Integration

This module provides middleware for securing LangGraph agents with Tenuo.
It solves the key management problem by keeping private keys out of graph state.

LangGraph Pattern (TenuoToolNode):
    Use TenuoToolNode as a drop-in replacement for LangGraph's ToolNode.
    This is the recommended path for existing StateGraph graphs — including
    multi-agent supervisor patterns.

    from tenuo.langgraph import TenuoToolNode, guard_node, load_tenuo_keys

    load_tenuo_keys()  # reads TENUO_KEY_* env vars into KeyRegistry

    # Supervisor node validates warrant covers the tools it will dispatch to
    def supervisor(state: State) -> dict:
        ...

    # Tool node enforces per-call authorization (tool name + argument constraints)
    tool_node = TenuoToolNode([search_tool, write_tool])

    graph.add_node("supervisor", guard_node(supervisor, required_tools=["search"]))
    graph.add_node("tools", tool_node)

Multi-Agent Delegation Pattern:
    Each agent holds an *attenuated* copy of the root warrant in graph state.
    Downstream nodes and tool-nodes only see the narrowed capability set.

    A delegated warrant is issued by the delegating agent, not by a trusted
    root, so it cannot be authorized on its own — enforcement would deny it
    with "Root warrant issuer is not trusted". Carry the path back to the root
    in a ``warrant_chain`` state field, root-first and *excluding* the leaf.
    This is only unnecessary when the delegating agent is itself a trusted
    root, which is rarely true beyond two levels.

    class State(TypedDict):
        messages: Annotated[list, add_messages]
        warrant: Warrant
        warrant_chain: list  # parents, root-first, excluding `warrant`

    # Supervisor narrows its warrant for a sub-agent and appends itself
    # to the chain the sub-agent will present.
    @tenuo_node
    def supervisor(state: State, bound_warrant: BoundWarrant) -> dict:
        researcher_warrant = bound_warrant.grant(
            to=researcher_pubkey,
            allow=["search", "read"],
            ttl=300,
        )
        return {
            "warrant": researcher_warrant,
            "warrant_chain": [*state.get("warrant_chain", []), bound_warrant.warrant],
        }

    # Researcher's TenuoToolNode can only call search/read — not write
    researcher_tools = TenuoToolNode([search_tool, read_tool, write_tool])

    Entries may be ``Warrant`` objects or base64 tokens. A chain that does not
    hash-link to the leaf, or that does not root in a trusted issuer, is
    denied. When a graph cannot thread the chain through state, pass it once
    at construction (``TenuoToolNode([...], warrant_chain=[root])``) or wrap
    the invocation in ``tenuo.chain_scope([root])``; the state field wins when
    more than one is present.

LangChain 1.x Pattern (TenuoMiddleware):
    Recommended for create_agent(). Same enforcement path as TenuoToolNode:
    intercepts model calls (tool filtering) and tool calls (authorization).
    Requires langchain>=1.0. Use TenuoToolNode for StateGraph + ToolNode graphs.

    from langchain.agents import create_agent
    from tenuo.langgraph import TenuoMiddleware, load_tenuo_keys

    load_tenuo_keys()

    agent = create_agent(
        model="gpt-4.1",
        tools=[search_tool, file_tool],
        middleware=[TenuoMiddleware()],
    )

    result = agent.invoke({
        "messages": [HumanMessage("search for AI papers")],
        "warrant": root_warrant,
    })

Security Model (Local vs Remote PEP):
    This middleware acts as a **Local Policy Enforcement Point (PEP)**. It protects
    the agent from unauthorized tool usage *before* execution.

    However, for complete security (Defense-in-Depth), the tools themselves
    (or the APIs they call) must also verify authorization. Use `bound_warrant.token`
    to pass the signed warrant to remote services.

See docs: https://tenuo.ai/langgraph
"""

import logging
import os
import uuid
from functools import wraps
from typing import Any, Callable, Dict, List, Optional, TypeVar, Union

from tenuo_core import Warrant

# Check version compatibility on import (warns, doesn't fail)
from tenuo._version_compat import check_langgraph_compat  # noqa: E402

from ._enforcement import (
    enforce_tool_call,
    enforce_tool_call_async,
    filter_tools_by_warrant,
    split_presented_warrant,
)
from .bound_warrant import BoundWarrant
from .config import resolve_trusted_roots
from .approval import ApprovalDenied, ApprovalRequired, ApprovalVerificationError
from .exceptions import ApprovalGateTriggered, ConfigurationError, InsufficientApprovals
from .keys import KeyRegistry, load_signing_key_from_env

check_langgraph_compat()

# Optional LangGraph imports
try:
    from langchain_core.messages import ToolMessage
    from langchain_core.runnables import RunnableConfig
    from langchain_core.tools import BaseTool
    from langgraph.prebuilt import ToolNode  # type: ignore[import-not-found]

    LANGGRAPH_AVAILABLE = True
except (ImportError, TypeError):
    # TypeError can happen on Python 3.9 with old typing/Pydantic interactions in langchain
    LANGGRAPH_AVAILABLE = False
    ToolNode = object  # type: ignore
    BaseTool = object  # type: ignore
    RunnableConfig = dict  # type: ignore

# wrap_tool_call / awrap_tool_call need langgraph-prebuilt >= 1.0.2 (Python 3.10+).
# Older installs (e.g. LangGraph 0.2.x, the Python 3.9 resolution) lack this API.
# TenuoToolNode requires this hook to enforce authorization; construction raises RuntimeError
# when unsupported. This flag lets callers and tests detect support ahead of time.
if LANGGRAPH_AVAILABLE:
    import inspect as _inspect
    WRAP_TOOL_CALL_SUPPORTED = "wrap_tool_call" in _inspect.signature(ToolNode.__init__).parameters
    del _inspect
else:
    WRAP_TOOL_CALL_SUPPORTED = False

# Optional middleware imports (langchain 1.0+)
try:
    from langchain.agents.middleware import (  # type: ignore[import-not-found]
        AgentMiddleware,
        ModelRequest,
        ModelResponse,
    )
    from langchain.tools.tool_node import ToolCallRequest  # type: ignore[import-not-found]

    MIDDLEWARE_AVAILABLE = True
except ImportError:
    MIDDLEWARE_AVAILABLE = False
    AgentMiddleware = object  # type: ignore
    ModelRequest = object  # type: ignore
    ModelResponse = object  # type: ignore
    ToolCallRequest = object  # type: ignore

logger = logging.getLogger("tenuo.langgraph")

F = TypeVar("F", bound=Callable)


def _warrant_stack_from_bound(bw: "BoundWarrant") -> Optional[str]:
    """Encode the bound warrant as a single-element base64 CBOR WarrantStack.

    LangGraph operates on single delegated warrants (no multi-hop chain object
    in Python state), so chain_length=1 and warrant_stack contains just the
    leaf warrant.  This gives the control plane enough context to reconstruct
    the issuer and warrant ID even without a full ChainVerificationResult.
    Returns None on any failure so callers always degrade gracefully.
    """
    try:
        from tenuo_core import encode_warrant_stack
        w = getattr(bw, "warrant", None)
        if w is not None:
            return encode_warrant_stack([w])
    except Exception:
        pass
    return None


# =============================================================================
# Shared Authorization Helpers (used by TenuoMiddleware + TenuoToolNode)
# =============================================================================


def _observe_unresolved(
    tool_name: str,
    tool_args: Dict[str, Any],
    error: Exception,
    control_plane: Optional[Any],
    request_id: str,
) -> bool:
    """Observe mode: record a call whose warrant could not be resolved.

    A missing or undecodable warrant is a denial like any other, so observe
    mode logs the would-deny and lets the call run. Returns False in enforce
    mode, so the caller denies as before.
    """
    from ._enforcement import EnforcementResult, _apply_observe_mode
    from .config import should_block_violation

    if should_block_violation():
        return False
    result = _apply_observe_mode(
        EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=dict(tool_args or {}),
            denial_reason=f"warrant could not be resolved: {error}",
            error_type="configuration_error",
        )
    )
    if control_plane:
        try:
            control_plane.emit_for_enforcement(result, request_id=request_id)
        except Exception:
            logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)
    return True


def _tool_defaults(request: Any, tool_args: Any) -> Dict[str, Any]:
    """Values the tool will use for arguments this call leaves out."""
    from ._arg_types import tool_input_schema
    from ._defaults import schema_defaults

    return schema_defaults(tool_input_schema(getattr(request, "tool", None)), tool_args or {})


def _argument_type_denial(
    request: Any,
    tool_name: str,
    tool_args: Dict[str, Any],
    control_plane: Optional[Any],
    request_id: str,
    debug: bool,
) -> Optional[Any]:
    """Deny a call whose arguments the tool would convert before running.

    Authorization sees the arguments as the model sent them; the tool then
    validates them against its schema and may convert ``"22"`` to ``22`` or
    ``"off"`` to ``False``. A value of another JSON type than the schema
    declares is refused here, so the tool only runs with the values that
    were authorized. Returns the denial message, or ``None`` to continue.
    """
    from ._arg_types import argument_type_mismatches, tool_input_schema
    from ._enforcement import EnforcementResult, _apply_observe_mode
    from .config import should_block_violation

    mismatched = argument_type_mismatches(
        tool_input_schema(getattr(request, "tool", None)), tool_args
    )
    if not mismatched:
        return None
    reason = "argument type does not match the tool schema: " + ", ".join(mismatched)
    result = EnforcementResult(
        allowed=False,
        tool=tool_name,
        arguments=dict(tool_args or {}),
        denial_reason=reason,
        constraint_violated=mismatched[0],
        error_type="constraint_violation",
    )
    blocking = should_block_violation()
    if not blocking:
        result = _apply_observe_mode(result)
    if control_plane:
        try:
            control_plane.emit_for_enforcement(result, request_id=request_id)
        except Exception:
            logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)
    if not blocking:
        return None
    logger.warning(f"[{request_id}] Tool '{tool_name}' denied: {reason}")
    return ToolMessage(
        content=f"Authorization denied: {reason}" if debug else f"Authorization denied (ref: {request_id})",
        tool_call_id=request.tool_call.get("id", "unknown"),
        status="error",
    )


def _authorize_tool_request(
    request: Any,
    handler: Callable[..., Any],
    *,
    bw_factory: Callable[[Any], "BoundWarrant"],
    chain_factory: Optional[Callable[[Any], Optional[List[Any]]]] = None,
    require_constraints: bool = False,
    trusted_roots: Optional[List[Any]] = None,
    approval_handler: Optional[Any] = None,
    approvals: Optional[Any] = None,
    control_plane: Optional[Any] = None,
    debug: bool = False,
) -> Any:
    """Shared sync authorization logic for LangGraph tool call requests.

    Both TenuoMiddleware and TenuoToolNode delegate here.

    Args:
        request: Tool call request with .tool_call and .state/.runtime attrs.
        handler: Downstream handler to call on success.
        bw_factory: Callable that extracts a BoundWarrant from the request.
            Raises on failure (e.g. missing warrant or key).
        chain_factory: Callable that extracts the parent warrant chain from the
            request, or None to leave any ambient ``chain_scope()`` in effect.
            Raises on a malformed chain, which is handled as a config error.
        debug: If True, include detailed denial reasons in ToolMessages.
    """
    import time

    request_id = str(uuid.uuid4())
    tool_call = request.tool_call
    tool_name = tool_call.get("name", "unknown")
    tool_args = tool_call.get("args", {})

    type_denial = _argument_type_denial(
        request, tool_name, tool_args, control_plane, request_id, debug
    )
    if type_denial is not None:
        return type_denial

    # A malformed chain is resolved here, alongside the warrant, so it denies
    # the call rather than silently falling back to a leaf-only check.
    try:
        bw = bw_factory(request)
        warrant_chain = chain_factory(request) if chain_factory is not None else None
    except Exception as e:
        if _observe_unresolved(tool_name, tool_args, e, control_plane, request_id):
            return handler(request)
        logger.warning(f"[{request_id}] Failed to resolve warrant authority from state: {e}")
        error_msg = (
            f"Configuration error: {e}" if debug
            else f"Security configuration error (ref: {request_id})"
        )
        return ToolMessage(
            content=error_msg,
            tool_call_id=tool_call.get("id", "unknown"),
            status="error",
        )

    start_ns = time.perf_counter_ns()
    try:
        result = enforce_tool_call(
            tool_name=tool_name,
            tool_args=tool_args,
            bound_warrant=bw,
            require_constraints=require_constraints,
            trusted_roots=trusted_roots,
            approval_handler=approval_handler,
            approvals=approvals,
            warrant_chain=warrant_chain,
            defaults=_tool_defaults(request, tool_args),
        )
    except (ApprovalGateTriggered, ApprovalRequired, ApprovalDenied, ApprovalVerificationError):
        raise

    if control_plane:
        latency_us = (time.perf_counter_ns() - start_ns) // 1000
        try:
            control_plane.emit_for_enforcement(
                result, chain_result=result.chain_result,
                latency_us=latency_us, request_id=request_id,
                warrant_stack_override=_warrant_stack_from_bound(bw),
            )
        except Exception:
            logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)

    if not result.allowed:
        if result.error_type == "insufficient_approvals":
            meta = result.approval_metadata or {}
            raise InsufficientApprovals(
                required=meta.get("need", 0),
                received=meta.get("got", 0),
                detail=result.denial_reason or "",
            )
        logger.warning(f"[{request_id}] Tool '{tool_name}' denied: {result.denial_reason}")
        error_msg = (
            f"Authorization denied: {result.denial_reason}" if debug
            else f"Authorization denied (ref: {request_id})"
        )
        return ToolMessage(
            content=error_msg,
            tool_call_id=tool_call.get("id", "unknown"),
            status="error",
        )

    logger.debug(f"[{request_id}] Tool '{tool_name}' authorized")
    return handler(request)


async def _authorize_tool_request_async(
    request: Any,
    handler: Callable[..., Any],
    *,
    bw_factory: Callable[[Any], "BoundWarrant"],
    chain_factory: Optional[Callable[[Any], Optional[List[Any]]]] = None,
    require_constraints: bool = False,
    trusted_roots: Optional[List[Any]] = None,
    approval_handler: Optional[Any] = None,
    approvals: Optional[Any] = None,
    control_plane: Optional[Any] = None,
    debug: bool = False,
) -> Any:
    """Shared async authorization logic for LangGraph tool call requests."""
    import time

    request_id = str(uuid.uuid4())
    tool_call = request.tool_call
    tool_name = tool_call.get("name", "unknown")
    tool_args = tool_call.get("args", {})

    type_denial = _argument_type_denial(
        request, tool_name, tool_args, control_plane, request_id, debug
    )
    if type_denial is not None:
        return type_denial

    try:
        bw = bw_factory(request)
        warrant_chain = chain_factory(request) if chain_factory is not None else None
    except Exception as e:
        if _observe_unresolved(tool_name, tool_args, e, control_plane, request_id):
            return await handler(request)
        logger.warning(f"[{request_id}] Failed to resolve warrant authority from state: {e}")
        error_msg = (
            f"Configuration error: {e}" if debug
            else f"Security configuration error (ref: {request_id})"
        )
        return ToolMessage(
            content=error_msg,
            tool_call_id=tool_call.get("id", "unknown"),
            status="error",
        )

    start_ns = time.perf_counter_ns()
    try:
        result = await enforce_tool_call_async(
            tool_name=tool_name,
            tool_args=tool_args,
            bound_warrant=bw,
            require_constraints=require_constraints,
            trusted_roots=trusted_roots,
            approval_handler=approval_handler,
            approvals=approvals,
            warrant_chain=warrant_chain,
            defaults=_tool_defaults(request, tool_args),
        )
    except (ApprovalGateTriggered, ApprovalRequired, ApprovalDenied, ApprovalVerificationError):
        raise

    if control_plane:
        latency_us = (time.perf_counter_ns() - start_ns) // 1000
        try:
            control_plane.emit_for_enforcement(
                result, chain_result=result.chain_result,
                latency_us=latency_us, request_id=request_id,
                warrant_stack_override=_warrant_stack_from_bound(bw),
            )
        except Exception:
            logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)

    if not result.allowed:
        if result.error_type == "insufficient_approvals":
            meta = result.approval_metadata or {}
            raise InsufficientApprovals(
                required=meta.get("need", 0),
                received=meta.get("got", 0),
                detail=result.denial_reason or "",
            )
        logger.warning(f"[{request_id}] Tool '{tool_name}' denied: {result.denial_reason}")
        error_msg = (
            f"Authorization denied: {result.denial_reason}" if debug
            else f"Authorization denied (ref: {request_id})"
        )
        return ToolMessage(
            content=error_msg,
            tool_call_id=tool_call.get("id", "unknown"),
            status="error",
        )

    logger.debug(f"[{request_id}] Tool '{tool_name}' authorized")
    return await handler(request)


# =============================================================================
# Key Auto-Loading (Convention over Configuration)
# =============================================================================


def load_tenuo_keys(prefix: str = "TENUO_KEY_") -> int:
    """
    Auto-load signing keys from environment variables.

    Scans for env vars matching the prefix and registers them in KeyRegistry.

    Naming convention:
        TENUO_KEY_DEFAULT -> key_id="default"
        TENUO_KEY_WORKER_1 -> key_id="worker-1"
        TENUO_KEY_MY_SERVICE -> key_id="my-service"

    Args:
        prefix: Environment variable prefix (default: "TENUO_KEY_")

    Returns:
        Number of keys loaded

    Example:
        # Set env vars:
        # TENUO_KEY_DEFAULT=base64...
        # TENUO_KEY_WORKER=base64...

        count = load_tenuo_keys()
        print(f"Loaded {count} keys")
    """
    registry = KeyRegistry.get_instance()
    loaded = 0

    for name, value in os.environ.items():
        if name.startswith(prefix) and value:
            # Convert TENUO_KEY_WORKER_1 -> worker-1
            key_id = name[len(prefix) :].lower().replace("_", "-")
            if not key_id:
                key_id = "default"

            try:
                key = load_signing_key_from_env(name)
                registry.register(key_id, key)
                logger.info(f"Auto-loaded key '{key_id}' from {name}")
                loaded += 1
            except Exception as e:
                logger.warning(f"Failed to load key from {name}: {e}")

    return loaded


# =============================================================================
# TenuoMiddleware - Primary Integration (LangChain 1.0+)
# =============================================================================


class TenuoMiddleware(AgentMiddleware if MIDDLEWARE_AVAILABLE else object):  # type: ignore
    """
    Middleware for securing LangGraph agents with Tenuo authorization.

    Recommended for LangChain 1.x ``create_agent()``. The middleware intercepts
    tool calls and model requests and enforces authorization from the warrant
    in state. For a custom StateGraph, use ``TenuoToolNode``.

    Features:
        - Automatic tool call authorization with PoP signing
        - Optional tool filtering (only show authorized tools to the LLM)
        - Opaque error messages (prevents constraint probing)
        - Audit logging for compliance

    Usage:
        from langchain.agents import create_agent
        from tenuo.langgraph import TenuoMiddleware, load_tenuo_keys

        load_tenuo_keys()  # Auto-load TENUO_KEY_* env vars

        agent = create_agent(
            model="gpt-4.1",
            tools=[search_tool, file_tool],
            middleware=[TenuoMiddleware()],
        )

        # Invoke with warrant in state
        result = agent.invoke({
            "messages": [HumanMessage("search for AI papers")],
            "warrant": root_warrant,
        })

    Configuration:
        key_id: Which signing key to use (default: from config or "default")
        filter_tools: If True, only show authorized tools to LLM (default: True)
        require_constraints: Require constraints for sensitive tools (default: False)
    """

    def __init__(
        self,
        *,
        key_id: Optional[str] = None,
        filter_tools: bool = True,
        require_constraints: bool = False,
        debug: bool = False,
        trusted_roots: Optional[List[Any]] = None,
        warrant_chain: Optional[List[Any]] = None,
        approval_handler: Optional[Any] = None,
        approvals: Optional[Any] = None,
        control_plane: Optional[Any] = None,
    ):
        """
        Initialize TenuoMiddleware.

        Args:
            key_id: Explicit key_id to use (overrides config["tenuo_key_id"])
            filter_tools: Filter tools presented to LLM based on warrant
            require_constraints: Require constraints for sensitive tools
            debug: If True, returns detailed error messages to the LLM (DEV ONLY)
            trusted_roots: List of trusted issuer public keys (tenuo_core.PublicKey).
                Warrant issuers are verified against these roots via
                Authorizer.authorize_one() — closes the self-signed trust gap.
                Always supply in production. Emits SecurityWarning when omitted.
            warrant_chain: Default parent warrants (root-first, excluding the leaf)
                for graphs that do not carry a ``warrant_chain`` state field.
                The state field takes precedence when present.
            approval_handler: Handler for warrant approval gates (e.g. ``cli_prompt``)
        """
        if not MIDDLEWARE_AVAILABLE:
            raise ImportError(
                "LangChain middleware requires langchain>=1.0. "
                "Install with: uv pip install 'langchain>=1.0'"
            )
        super().__init__()
        self._key_id = key_id
        self._filter_tools = filter_tools
        self._require_constraints = require_constraints
        self._debug = debug
        self._trusted_roots = trusted_roots
        self._warrant_chain = warrant_chain
        self._approval_handler = approval_handler
        self._approvals = approvals
        if control_plane is None:
            from .control_plane import get_or_create
            control_plane = get_or_create()
        self._control_plane = control_plane

    def _get_bound_warrant_from_request(
        self,
        state: Any,
        runtime: Any,
    ) -> BoundWarrant:
        """Extract and bind warrant from agent state."""
        # Use runtime.config for key_id if available
        config = getattr(runtime, "config", None) or {}
        return _get_bound_warrant(state, config, key_id=self._key_id)

    def _get_warrant_chain_from_request(self, request: Any) -> Optional[List[Any]]:
        """Read the parent chain from agent state, falling back to the default."""
        state = request.state
        state_dict = state if isinstance(state, dict) else vars(state)
        return _get_warrant_chain(state_dict, self._warrant_chain)

    def wrap_model_call(
        self,
        request: "ModelRequest",
        handler: Callable[["ModelRequest"], "ModelResponse"],
    ) -> "ModelResponse":
        """
        Filter tools presented to the LLM based on warrant.

        This prevents the LLM from even attempting unauthorized tool calls,
        improving accuracy and reducing friction.
        """
        if not self._filter_tools:
            return handler(request)

        try:
            bw = self._get_bound_warrant_from_request(request.state, request.runtime)

            # Filter tools to only those allowed by warrant
            if hasattr(request, "tools") and request.tools:
                filtered = filter_tools_by_warrant(
                    list(request.tools),
                    bw,
                    get_name=lambda t: getattr(t, "name", str(t)),
                )
                return handler(request.override(tools=filtered))

        except Exception as e:
            # Fail closed: if warrant/filter resolution fails, show no tools to
            # the model so it cannot attempt any tool call.  The subsequent
            # wrap_tool_call will surface the auth error with a proper message.
            logger.warning(f"Tool filtering failed, hiding all tools from model: {e}")
            if hasattr(request, "tools") and request.tools:
                return handler(request.override(tools=[]))

        return handler(request)

    async def awrap_model_call(
        self,
        request: "ModelRequest",
        handler: Callable[["ModelRequest"], Any],
    ) -> "ModelResponse":
        """Async version of wrap_model_call — filters tools for async agents."""
        if not self._filter_tools:
            return await handler(request)

        try:
            bw = self._get_bound_warrant_from_request(request.state, request.runtime)

            if hasattr(request, "tools") and request.tools:
                filtered = filter_tools_by_warrant(
                    list(request.tools),
                    bw,
                    get_name=lambda t: getattr(t, "name", str(t)),
                )
                return await handler(request.override(tools=filtered))

        except Exception as e:
            logger.warning(f"Tool filtering failed, hiding all tools from model: {e}")
            if hasattr(request, "tools") and request.tools:
                return await handler(request.override(tools=[]))

        return await handler(request)

    def wrap_tool_call(
        self,
        request: "ToolCallRequest",
        handler: Callable[["ToolCallRequest"], Any],
    ) -> Any:
        """
        Authorize each tool call against the warrant.

        Returns opaque error messages to prevent constraint probing attacks.
        """
        return self._authorize_and_run(request, handler, is_async=False)

    async def awrap_tool_call(
        self,
        request: "ToolCallRequest",
        handler: Callable[["ToolCallRequest"], Any],
    ) -> Any:
        """Async version of wrap_tool_call — authorizes tool calls for async agents."""
        return await self._authorize_and_run_async(request, handler)

    def _bw_factory(self, request: Any) -> "BoundWarrant":
        """Extract BoundWarrant from a middleware request."""
        return self._get_bound_warrant_from_request(request.state, request.runtime)

    def _authorize_and_run(
        self,
        request: "ToolCallRequest",
        handler: Callable[["ToolCallRequest"], Any],
        *,
        is_async: bool = False,
    ) -> Any:
        """Sync authorization — delegates to shared helper."""
        return _authorize_tool_request(
            request, handler,
            bw_factory=self._bw_factory,
            chain_factory=self._get_warrant_chain_from_request,
            require_constraints=self._require_constraints,
            trusted_roots=resolve_trusted_roots(self._trusted_roots),
            approval_handler=self._approval_handler,
            approvals=self._approvals,
            control_plane=self._control_plane,
            debug=self._debug,
        )

    async def _authorize_and_run_async(
        self,
        request: "ToolCallRequest",
        handler: Callable[["ToolCallRequest"], Any],
    ) -> Any:
        """Async authorization — delegates to shared helper."""
        return await _authorize_tool_request_async(
            request, handler,
            bw_factory=self._bw_factory,
            chain_factory=self._get_warrant_chain_from_request,
            require_constraints=self._require_constraints,
            trusted_roots=resolve_trusted_roots(self._trusted_roots),
            approval_handler=self._approval_handler,
            approvals=self._approvals,
            control_plane=self._control_plane,
            debug=self._debug,
        )


# =============================================================================
# Core: Get BoundWarrant from State + Config
# =============================================================================


def _get_key_id_from_config(config: Optional[Dict[str, Any]]) -> str:
    """Extract key_id from LangGraph config, with fallback to 'default'."""
    if config is None:
        return "default"

    # LangGraph stores custom config in "configurable"
    configurable = config.get("configurable", {})
    return configurable.get("tenuo_key_id", "default")


_MAX_WARRANT_B64 = 64 * 1024


def _check_warrant_token_sizes(warrant: Any) -> None:
    """Keep the pre-decode limit for both direct and chain-list tokens."""
    entries = warrant if isinstance(warrant, (list, tuple)) else [warrant]
    for index, entry in enumerate(entries):
        if isinstance(entry, str) and len(entry) > _MAX_WARRANT_B64:
            raise ConfigurationError(
                f"Warrant token at index {index} is {len(entry)} bytes, exceeding the "
                f"{_MAX_WARRANT_B64} byte safety limit. Possible corruption or attack."
            )


def _get_warrant_chain(
    state: Dict[str, Any],
    fallback: Optional[List[Any]] = None,
) -> Optional[List[Any]]:
    """Read the parent warrant chain from graph state.

    A delegated warrant is issued by the delegating holder, not by a trusted
    root, so it can only be authorized when the path back to the root is
    presented alongside it. State carries that path in ``warrant_chain``,
    root-first and **excluding** the leaf in ``warrant``.

    Returns ``None`` when state carries no chain, which leaves any ambient
    ``chain_scope()`` in effect. Entries may be ``Warrant`` objects or base64
    tokens; anything else raises so a malformed chain fails closed instead of
    silently degrading to a leaf-only check.
    """
    chain = state.get("warrant_chain")
    embedded = _stack_parents(state.get("warrant"))
    if chain is None or (isinstance(chain, (list, tuple)) and not chain):
        if embedded:
            return embedded
        chain = fallback
    elif embedded:
        raise ConfigurationError(
            "State has both a multi-warrant stack in 'warrant' and an explicit "
            "'warrant_chain'. Present the chain one way: either the stack as the "
            "warrant, or the leaf plus warrant_chain."
        )
    if chain is None or (isinstance(chain, (list, tuple)) and not chain):
        return None
    if isinstance(chain, (str, bytes)) or not isinstance(chain, (list, tuple)):
        raise ConfigurationError(
            "State field 'warrant_chain' must be a list of parent warrants "
            f"(root-first, excluding the leaf), got {type(chain).__name__}."
        )

    parents: List[Any] = []
    for index, parent in enumerate(chain):
        if isinstance(parent, str):
            if len(parent) > _MAX_WARRANT_B64:
                raise ConfigurationError(
                    f"warrant_chain[{index}] is {len(parent)} bytes, exceeding the "
                    f"{_MAX_WARRANT_B64} byte safety limit. Possible corruption or attack."
                )
            try:
                parents.append(Warrant.from_base64(parent))
            except Exception as e:
                raise ConfigurationError(
                    f"Failed to decode warrant_chain[{index}] from string token: {e}"
                )
        elif isinstance(parent, Warrant):
            parents.append(parent)
        else:
            raise ConfigurationError(
                f"warrant_chain[{index}] must be a Warrant or base64 token, "
                f"got {type(parent).__name__}."
            )
    return parents


def _stack_parents(warrant: Any) -> Optional[List[Any]]:
    """Parents carried inside ``state["warrant"]`` when it holds a whole chain.

    ``warrant`` may be an encoded WarrantStack or a root-first list, the same
    forms every other adapter accepts through ``split_presented_warrant``.
    Returns ``None`` for a single warrant. Decode errors are left to
    ``_get_bound_warrant``, which reports them.
    """
    if not isinstance(warrant, (str, list, tuple)):
        return None
    _check_warrant_token_sizes(warrant)
    try:
        _, parents = split_presented_warrant(warrant)
    except Exception:
        return None
    return parents or None


def _get_bound_warrant(
    state: Dict[str, Any],
    config: Optional[Dict[str, Any]] = None,
    *,
    key_id: Optional[str] = None,
) -> BoundWarrant:
    """
    Get BoundWarrant from state warrant + key from registry.

    Key resolution order:
    1. Explicit key_id parameter
    2. config["configurable"]["tenuo_key_id"]
    3. "default"

    Args:
        state: Graph state containing 'warrant'
        config: LangGraph config (optional)
        key_id: Explicit key_id override (optional)

    Returns:
        BoundWarrant

    Raises:
        ConfigurationError: If warrant missing or key not found
    """
    # Get warrant from state
    warrant = state.get("warrant")
    if not warrant:
        raise ConfigurationError(
            "State is missing 'warrant' field. Ensure your State TypedDict includes 'warrant: Warrant'."
        )

    # Auto-inflate from a string token (single warrant or WarrantStack) or a
    # root-first list, for serialization safety. The leaf is bound here; any
    # parents in a stack are read by _get_warrant_chain.
    _check_warrant_token_sizes(warrant)
    if isinstance(warrant, (str, list, tuple)):
        try:
            warrant, _ = split_presented_warrant(warrant)
        except Exception as e:
            raise ConfigurationError(f"Failed to decode warrant from string token: {e}")

    if key_id is None:
        # Try config first
        resolved_key_id = _get_key_id_from_config(config)
    else:
        resolved_key_id = key_id

    # Get key from registry
    registry = KeyRegistry.get_instance()
    try:
        key = registry.get(resolved_key_id)
    except KeyError:
        raise ConfigurationError(
            f"Key '{resolved_key_id}' not found in KeyRegistry. "
            f"Either register it manually or use load_tenuo_keys() to load from env vars."
        )

    # Bind key to warrant, carrying the configured trust anchor so nodes that
    # call validate()/headers() on the injected BoundWarrant are not left
    # without one. Adapters still pass trusted_roots explicitly at enforcement
    # time, which takes precedence over what is attached here.
    if isinstance(warrant, BoundWarrant):
        # Already bound - use as-is (rare in state)
        return warrant
    elif hasattr(warrant, "bind"):
        return warrant.bind(key, trusted_roots=resolve_trusted_roots(None))

    raise ConfigurationError(f"Invalid warrant type in state: {type(warrant)}")


def _verify_node_warrant(
    node_name: str,
    bw: BoundWarrant,
    warrant_chain: Optional[List[Any]],
    trusted_roots: Optional[List[Any]],
    required_tools: Optional[List[str]],
) -> None:
    """Verify the warrant in state before a guarded node runs.

    Checks the chain back to a trusted root (signatures, linkage, expiry,
    revocation), that the bound key is the warrant's holder, and that the
    warrant grants every tool in ``required_tools``. Tool arguments are not
    checked here; ``TenuoToolNode`` checks each call's arguments.

    Raises ConfigurationError on a denial, unless observe mode logs it.
    """
    from tenuo_core import Authorizer

    from ._enforcement import EnforcementResult, _apply_observe_mode, _get_allowed_tools
    from .decorators import chain_scope
    from .runtime import apply_runtime_revocation, get_runtime

    roots = resolve_trusted_roots(trusted_roots)
    if roots is None:
        runtime = get_runtime()
        if runtime is not None:
            roots = list(runtime.trusted_roots)
    if not roots:
        raise ConfigurationError(
            f"Node '{node_name}': no trusted roots to verify the warrant against. "
            "Pass guard_node(..., trusted_roots=[...]) or call "
            "tenuo.configure(trusted_roots=[...])."
        )

    parents = warrant_chain if warrant_chain is not None else (chain_scope() or [])
    reason: Optional[str] = None
    try:
        # Same strict leaf expiry as enforce_tool_call, before the chain check
        # (which allows clock tolerance).
        if bw.warrant.is_expired():
            raise ConfigurationError("warrant has expired")
        authorizer = Authorizer(trusted_roots=roots)
        apply_runtime_revocation(authorizer)
        authorizer.verify_chain([*parents, bw.warrant])
    except Exception as e:
        reason = f"warrant verification failed: {e}"
    else:
        if bw.warrant.authorized_holder.to_bytes() != bw.holder_key.to_bytes():
            reason = "the bound signing key is not the warrant holder"
        elif required_tools:
            allowed = _get_allowed_tools(bw)
            # Issuer warrants expose ``tools=None`` because they carry issuance
            # authority, not execution capabilities. Only an explicit wildcard
            # execution capability satisfies arbitrary required tools.
            if allowed is None:
                allowed = []
            elif "*" in allowed:
                allowed = list(required_tools)
            missing = [t for t in required_tools if t not in allowed]
            if missing:
                reason = f"warrant does not grant required tool(s): {', '.join(missing)}"
    if reason is None:
        return

    result = _apply_observe_mode(
        EnforcementResult(allowed=False, tool=node_name, arguments={}, denial_reason=reason)
    )
    if not result.allowed:
        raise ConfigurationError(f"Authorization failed in node '{node_name}': {reason}")


# =============================================================================
# guard_node() - Wrapper for Pure Nodes
# =============================================================================


def guard_node(
    node: Callable,
    *,
    key_id: Optional[str] = None,
    inject_warrant: bool = False,
    required_tools: Optional[List[str]] = None,
    trusted_roots: Optional[List[Any]] = None,
) -> Callable:
    """
    Wrap a LangGraph node with Tenuo authorization.

    Validates, before the node runs, that:
    1. The ``warrant`` field is present in state and can be bound to a key.
    2. The warrant chains to a trusted root (with ``warrant_chain`` from
       state for delegated warrants), has not expired or been revoked, and
       the bound key is its holder.
    3. If ``required_tools`` is provided, the warrant grants *all* of those
       tools — use this on supervisor nodes to fail fast before any sub-graph
       work begins, rather than discovering a missing capability mid-execution.

    Per-argument constraint enforcement (e.g. checking ``query`` matches a
    pattern) happens at ``TenuoToolNode`` time, not here.

    Args:
        node: The node function (state) -> dict
        key_id: Explicit key_id (default: from config or "default")
        inject_warrant: If True, pass bound_warrant as kwarg to the node
        required_tools: Optional list of tool names the warrant must grant.
        trusted_roots: Trusted issuer public keys. Defaults to the configured
            ``trusted_roots``.

    Raises:
        ConfigurationError: If the warrant is missing, cannot be bound, or
            fails verification. In observe mode a verification failure is
            logged and the node runs.

    Returns:
        Wrapped node function

    Example::

        def researcher(state: State) -> dict:
            return {"messages": [...]}

        # Validate warrant covers both tools before the node runs:
        graph.add_node("researcher", guard_node(researcher, required_tools=["search", "read"]))
    """

    import inspect

    sig = inspect.signature(node)
    accepts_config = "config" in sig.parameters or any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
    )

    @wraps(node)
    def wrapper(
        state: Union[Dict[str, Any], Any],
        config: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        if config is None and "config" in kwargs:
            config = kwargs["config"]

        state_dict = state if isinstance(state, dict) else vars(state)

        try:
            bw = _get_bound_warrant(state_dict, config, key_id=key_id)
            warrant_chain = _get_warrant_chain(state_dict)
        except Exception as e:
            raise ConfigurationError(f"Authorization failed in node '{node.__name__}': {e}") from e

        # Verify the warrant (trusted root, expiry, holder, required tools)
        # before the node runs, not only that it binds.
        _verify_node_warrant(node.__name__, bw, warrant_chain, trusted_roots, required_tools)

        if inject_warrant:
            kwargs["bound_warrant"] = bw

        if config and accepts_config:
            return node(state, config=config, **kwargs)
        else:
            return node(state, **kwargs)

    # LangGraph injects config, runtime, store, etc. only for parameters in
    # inspect.signature(), which ``@wraps`` points at the node. Add ``config`` so
    # pure nodes still honor ``tenuo_key_id``; hide the injected ``bound_warrant``.
    params = [p for p in sig.parameters.values() if not (inject_warrant and p.name == "bound_warrant")]
    if "config" not in sig.parameters:
        # Keyword-only so it is valid after any parameter, but it must precede **kwargs.
        at = -1 if params and params[-1].kind == inspect.Parameter.VAR_KEYWORD else len(params)
        params.insert(at, inspect.Parameter("config", inspect.Parameter.KEYWORD_ONLY, default=None))
    wrapper.__signature__ = sig.replace(parameters=params)  # type: ignore[attr-defined]

    return wrapper


# =============================================================================
# @tenuo_node - Decorator with Explicit Access
# =============================================================================


def tenuo_node(func: F) -> F:
    """
    Decorator for LangGraph nodes that need explicit BoundWarrant access.

    Injects `bound_warrant` as a keyword argument. Use this when you need
    to check permissions, delegate, or attenuate within the node.

    For simple authorization (just ensuring the warrant is valid), prefer
    the `guard()` wrapper which keeps nodes pure.

    Args:
        func: Node function with signature (state, bound_warrant=...) -> dict

    Returns:
        Wrapped function

    Example:
        @tenuo_node
        def my_agent(state: State, bound_warrant: BoundWarrant) -> dict:
            # Check permissions before expensive operation
            if not bound_warrant.allows("search"):
                return {"messages": ["Not authorized for search"]}

            # Delegate to sub-agent
            child_warrant = bound_warrant.grant(
                to=worker_pubkey,
                allow=["search"],
                ttl=60
            )
            return {"messages": [...], "warrant": child_warrant}
    """

    @wraps(func)
    def wrapper(
        state: Union[Dict[str, Any], Any],
        config: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        state_dict = state if isinstance(state, dict) else vars(state)

        try:
            bw = _get_bound_warrant(state_dict, config)
        except Exception as e:
            raise ConfigurationError(f"Failed to bind warrant in node '{func.__name__}': {e}") from e

        kwargs["bound_warrant"] = bw

        return func(state, **kwargs)

    return wrapper  # type: ignore


# =============================================================================
# require_warrant - Manual Helper
# =============================================================================


def require_warrant(
    state: Dict[str, Any],
    config: Optional[Dict[str, Any]] = None,
) -> BoundWarrant:
    """
    Manually get BoundWarrant from state + config.

    Use this if you can't use decorators/wrappers.

    This binds the warrant; it does not authorize anything. Gate the call on
    ``enforce_tool_call``, which resolves trusted roots and verifies the
    delegation chain::

        from tenuo import enforce_tool_call

        def my_node(state, config=None):
            bw = require_warrant(state, config)
            result = enforce_tool_call(
                "search", {"query": "test"}, bw,
                trusted_roots=[root_key.public_key],
                warrant_chain=state.get("warrant_chain"),
            )
            if result.allowed:
                ...
    """
    return _get_bound_warrant(state, config)


# =============================================================================
# TenuoToolNode - Secure ToolNode
# =============================================================================


class TenuoToolNode(ToolNode if LANGGRAPH_AVAILABLE else object):  # type: ignore
    """
    A drop-in replacement for LangGraph's ToolNode with Tenuo authorization.

    Authorization is wired through ToolNode's own ``wrap_tool_call`` /
    ``awrap_tool_call`` hook parameters, so the parent handles all execution
    details — streaming, parallel dispatch, error handling, state injection,
    ``Command`` routing — without any reimplementation.

    Usage::

        from tenuo.langgraph import TenuoToolNode, load_tenuo_keys

        load_tenuo_keys()  # reads TENUO_KEY_* env vars

        tool_node = TenuoToolNode([search_tool, write_tool])
        graph.add_node("tools", tool_node)
        graph.invoke(state, config={"configurable": {"tenuo_key_id": "worker"}})

    Multi-agent pattern::

        researcher_node = TenuoToolNode([search_tool])
        executor_node   = TenuoToolNode([write_tool])
        # Each node enforces the warrant currently in state independently.

    Delegated warrants::

        # A warrant issued by a sub-agent's supervisor does not chain to a
        # trusted root on its own. Put the parents in state, root-first and
        # excluding the leaf, and this node presents the whole path:
        state = {
            "messages": [...],
            "warrant": researcher_warrant,   # issued by the supervisor
            "warrant_chain": [task_warrant], # issued by the trusted root
        }

    Args:
        tools: Tools to expose, as with LangGraph's ``ToolNode``.
        require_constraints: Require constraints for sensitive tools.
        trusted_roots: Trusted issuer public keys (``tenuo_core.PublicKey``).
        warrant_chain: Default parent warrants (root-first, excluding the leaf)
            for graphs that do not carry a ``warrant_chain`` state field. The
            state field takes precedence when present.
        key_id: Which signing key to use (default: from config or "default").
    """

    def __init__(
        self,
        tools: List[BaseTool],
        *,
        require_constraints: bool = False,
        trusted_roots: Optional[List[Any]] = None,
        warrant_chain: Optional[List[Any]] = None,
        approval_handler: Optional[Any] = None,
        approvals: Optional[Any] = None,
        control_plane: Optional[Any] = None,
        key_id: Optional[str] = None,
        **kwargs: Any,
    ):
        if not LANGGRAPH_AVAILABLE:
            raise ImportError(
                "LangGraph is required for TenuoToolNode. "
                "Install with: uv pip install langgraph"
            )

        _require_constraints = require_constraints
        _trusted_roots = trusted_roots
        _warrant_chain = warrant_chain
        _approval_handler = approval_handler
        _approvals = approvals
        if control_plane is None:
            from .control_plane import get_or_create
            control_plane = get_or_create()
        _control_plane = control_plane
        _key_id = key_id

        def _state_dict(request: Any) -> Dict[str, Any]:
            state = request.state
            return state if isinstance(state, dict) else vars(state)

        def _bw_factory(request: Any) -> Any:
            config = getattr(request.runtime, "config", None)
            return _get_bound_warrant(_state_dict(request), config, key_id=_key_id)

        def _chain_factory(request: Any) -> Optional[List[Any]]:
            return _get_warrant_chain(_state_dict(request), _warrant_chain)

        def _auth_wrap(request: Any, handler: Callable[..., Any]) -> Any:
            return _authorize_tool_request(
                request, handler,
                bw_factory=_bw_factory,
                chain_factory=_chain_factory,
                require_constraints=_require_constraints,
                trusted_roots=_trusted_roots,
                approval_handler=_approval_handler,
                approvals=_approvals,
                control_plane=_control_plane,
            )

        async def _auth_awrap(request: Any, handler: Callable[..., Any]) -> Any:
            return await _authorize_tool_request_async(
                request, handler,
                bw_factory=_bw_factory,
                chain_factory=_chain_factory,
                require_constraints=_require_constraints,
                trusted_roots=_trusted_roots,
                approval_handler=_approval_handler,
                approvals=_approvals,
                control_plane=_control_plane,
            )

        try:
            super().__init__(
                tools,
                wrap_tool_call=_auth_wrap,
                awrap_tool_call=_auth_awrap,
                **kwargs,
            )
            self._tenuo_hooks_active = True
        except TypeError as exc:
            raise RuntimeError(
                "TenuoToolNode requires langgraph-prebuilt >= 1.0.2 (wrap_tool_call support). "
                "Authorization enforcement cannot be applied on this version. "
                "Upgrade langgraph or use TenuoMiddleware instead."
            ) from exc
        # Store for test introspection / approval param checks
        self._require_constraints = require_constraints
        self._warrant_chain = warrant_chain
        self._approval_handler = approval_handler
        self._approvals = approvals
        self._control_plane = control_plane
        self._key_id = key_id


__all__ = [
    # Primary API (Middleware)
    "TenuoMiddleware",
    # Key loading
    "load_tenuo_keys",
    # Node wrappers (alternative patterns)
    "guard_node",
    "tenuo_node",
    "require_warrant",
    # Legacy ToolNode (for existing graphs)
    "TenuoToolNode",
    # Flags
    "LANGGRAPH_AVAILABLE",
    "MIDDLEWARE_AVAILABLE",
]
