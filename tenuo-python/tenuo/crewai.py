"""
Tenuo CrewAI Adapter - Tool Authorization for Multi-Agent Workflows

Uses CrewAI's native hooks system for framework-level enforcement.
All tool calls are intercepted via before_tool_call hooks - no wrapping needed.

Compatibility:
    CrewAI: 1.5.0+ (requires the crewai.hooks API)
    Python: 3.9+

Version History:
    1.0.0: Initial release (tool wrapping)
    2.0.0: Hooks-based integration (breaking change)

Provides constraint enforcement for CrewAI tool calls with two tiers:

**Tier 1 (Guardrails)**: Runtime constraint checking without cryptography.
    Rejects out-of-policy tool calls in trusted application code. Catches hallucinated tool calls,
    argument constraint violations, and cross-agent tool confusion.

**Tier 2 (Warrant + PoP)**: Cryptographic authorization with Proof-of-Possession.
    Use it when a crew must verify signed, holder-bound authority. Each tool call is
    signed with the agent's private key, proving the caller holds the warrant.

Security Philosophy (Fail Closed):
    Tenuo follows a "fail closed" security model. When in doubt, deny:
    - Unknown constraint types are rejected (not silently passed)
    - Missing constraint attributes cause denial
    - Hallucinated tool arguments are blocked
    - Warrant without signing_key raises MissingSigningKey

Tool Namespacing:
    CrewAI tool names are not globally unique. Multiple agents may have tools
    named `search` with different implementations and security requirements.

    Tenuo internally namespaces tools as `agent_role::tool_name` to prevent
    cross-agent confusion. Resolution order:
    1. Check `agent_role::tool_name` (exact match)
    2. Fall back to `tool_name` (global default)
    3. Reject if neither exists

Usage (Global Hook - Recommended):
    from tenuo.crewai import GuardBuilder, Subpath, Pattern

    guard = (GuardBuilder()
        .allow("read_file", path=Subpath("/data"))
        .allow("send_email", recipients=Pattern("*@company.com"))
        .on_denial("raise")
        .build())

    # Register as global hook - ALL tool calls go through this guard
    guard.register()

Usage (Class-Based Hook, Global Scope):
    # CrewAI registers these methods globally when the class is instantiated.
    # They also apply to other crews in the process, not just this class.
    from crewai.project import CrewBase
    from crewai.hooks import before_tool_call

    @CrewBase
    class MyProjCrew:
        def __init__(self):
            self.guard = GuardBuilder().allow(...).build()

        @before_tool_call
        def authorize(self, context):
            return self.guard.authorize_hook(context)

Usage (Tier 2 - Warrant with PoP):
    from tenuo.crewai import GuardBuilder
    from tenuo import SigningKey, Warrant

    agent_key = SigningKey.generate()
    warrant = Warrant.mint_builder()...  # From control plane

    guard = (GuardBuilder()
        .with_warrant(warrant, agent_key)
        .build())

    guard.register()
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import threading
import time
import warnings
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    List,
    Literal,
    Optional,
    Union,
)

# Import constraint types from tenuo core
from tenuo import (
    CEL,
    All,
    AnyOf,
    Cidr,
    Contains,
    Exact,
    Not,
    NotOneOf,
    OneOf,
    Pattern,
    PublicKey,
    Range,
    Regex,
    SigningKey,
    Subset,
    UrlPattern,
    # Tier 2: Warrant types
    Warrant,
    Wildcard,
)
from ._builder import BaseGuardBuilder
from .config import resolve_trusted_roots, should_block_violation

# Import unified enforcement logic
from tenuo._enforcement import (
    DenialResult,
    EnforcementResult,
    _apply_observe_mode,
    _sign_path_trusted_roots,
    enforce_tool_call,
    enforce_tool_call_async,
    handle_denial,
    split_presented_warrant,
)

# Check version compatibility on import (warns, doesn't fail)
from tenuo._version_compat import check_crewai_compat  # noqa: E402
from tenuo.approval import ApprovalDenied, ApprovalRequired, ApprovalVerificationError

# Import Python-only security constraints
from tenuo.constraints import Shlex, Subpath, UrlSafe
from tenuo.exceptions import ApprovalExpired, ConfigurationError, InvalidApproval

# Import shared constraint checking logic from framework-agnostic core
from tenuo.core import check_constraint

if TYPE_CHECKING:
    from tenuo.approval import ApprovalHandler

check_crewai_compat()

# Import CrewAI hooks API (required for this integration)
try:
    from crewai.hooks import (  # type: ignore[import-not-found,import-untyped]
        ToolCallHookContext,
        get_before_tool_call_hooks,
        register_before_tool_call_hook,
        unregister_before_tool_call_hook,
    )

    HOOKS_AVAILABLE = True
except ImportError:
    HOOKS_AVAILABLE = False
    ToolCallHookContext = None  # type: ignore[misc,assignment]

logger = logging.getLogger("tenuo.crewai")


def enable_debug(handler: Optional[logging.Handler] = None) -> None:
    """Enable debug logging for Tenuo CrewAI adapter.

    Shows detailed authorization decisions, constraint checks, and namespace
    resolution. Useful for troubleshooting multi-agent crews.

    Args:
        handler: Optional custom handler. If None, logs to stderr.
    """
    logger.setLevel(logging.DEBUG)
    if handler is None:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s:%(message)s"))
    if not logger.handlers:
        logger.addHandler(handler)


# Type alias for constraint types
Constraint = Union[
    Pattern,
    Exact,
    OneOf,
    Range,
    Regex,
    Cidr,
    UrlPattern,
    Contains,
    Subset,
    Wildcard,
    AnyOf,
    All,
    Not,
    NotOneOf,
    CEL,
    Subpath,
    UrlSafe,
    Shlex,
]

# Denial modes
DenialMode = Literal["raise", "skip", "log"]

# Approval failures that enforce_tool_call raises instead of returning as a
# denial. Mapped to the error codes recorded in the audit event.
_APPROVAL_ERROR_CODES = (
    (ApprovalDenied, "APPROVAL_DENIED"),
    (ApprovalRequired, "APPROVAL_REQUIRED"),
    (ApprovalVerificationError, "APPROVAL_VERIFICATION_FAILED"),
    (InvalidApproval, "APPROVAL_VERIFICATION_FAILED"),
    (ApprovalExpired, "APPROVAL_VERIFICATION_FAILED"),
)
# Keep this as a literal tuple: older mypy versions cannot prove that a tuple
# produced by a comprehension contains only exception classes when it appears
# in an ``except`` clause.
_APPROVAL_ERRORS = (
    ApprovalDenied,
    ApprovalRequired,
    ApprovalVerificationError,
    InvalidApproval,
    ApprovalExpired,
)


def _normalize_role(role: str) -> str:
    """Canonical form of an agent role for namespace lookup.

    CrewAI roles are free text ("Researcher", "Senior  Analyst"), while policy
    keys are usually written in lower case. Matching ignores case and runs of
    whitespace so a namespaced policy is never skipped over its spelling.
    """
    return " ".join(role.split()).casefold()


def _hook_call_info(context: Any, agent_role: Optional[str]) -> "tuple[str, Any, Optional[str]]":
    """Read ``(tool_name, args, role)`` from a CrewAI ToolCallHookContext."""
    tool_name = getattr(context, "tool_name", None) or ""
    args = getattr(context, "tool_input", None) or {}
    effective_role = agent_role
    if effective_role is None:
        agent = getattr(context, "agent", None)
        if agent is not None:
            effective_role = getattr(agent, "role", None)
    return tool_name, args, effective_role


def _is_agent_adapter(agent: Any) -> bool:
    """Whether ``agent`` is a CrewAI agent adapter, which bypasses tool hooks."""
    try:
        from crewai.agents.agent_adapters.base_agent_adapter import (  # type: ignore[import-not-found]
            BaseAgentAdapter,
        )
    except Exception:
        return False
    return isinstance(agent, BaseAgentAdapter)


def _hook_tool_defaults(context: Any, args: Any) -> Dict[str, Any]:
    """Values the tool will use for arguments the model left out."""
    from ._arg_types import tool_input_schema
    from ._defaults import schema_defaults

    sent = args if isinstance(args, dict) else {}
    return schema_defaults(tool_input_schema(getattr(context, "tool", None)), sent)


def _hook_argument_type_mismatches(context: Any, args: Any) -> List[str]:
    """Arguments the tool's schema would convert before the tool runs.

    The hook authorizes ``context.tool_input`` as the model sent it; CrewAI
    then validates it against the tool's ``args_schema``, which converts
    ``"5000"`` to ``5000.0`` and ``"off"`` to ``False``. Naming those
    arguments lets the hook refuse the call instead.
    """
    from ._arg_types import argument_type_mismatches, tool_input_schema

    return argument_type_mismatches(tool_input_schema(getattr(context, "tool", None)), args)


# ======================================================================

# Exceptions
# ======================================================================



class TenuoCrewAIError(Exception):
    """Base exception for Tenuo CrewAI adapter errors."""

    error_code: str = "CREWAI_ERROR"

    def __init__(self, message: str):
        super().__init__(message)


class ToolDenied(TenuoCrewAIError):
    """Raised when a tool is not in the allowed list.

    This error indicates the tool was never authorized, not that a specific
    argument violated a constraint.
    """

    error_code = "TOOL_DENIED"

    def __init__(
        self,
        tool: str,
        reason: str,
        *,
        quick_fix: Optional[str] = None,
        allowed_tools: Optional[List[str]] = None,
    ):
        self.tool = tool
        self.reason = reason
        self.quick_fix = quick_fix or f".allow('{tool}', ...)"
        self.allowed_tools = allowed_tools

        msg = f"Tool '{tool}' denied: {reason}"
        msg += f"\n\n  Quick fix: {self.quick_fix}"
        msg += "\n  Docs: https://tenuo.ai/crewai"

        super().__init__(msg)


class CrewAIConstraintViolation(TenuoCrewAIError):
    """Raised when a tool argument violates a constraint.

    Attributes:
        tool: Name of the tool that was called
        argument: The parameter that violated the constraint
        value: The actual value that was passed
        constraint: The constraint that was violated
    """

    error_code = "CONSTRAINT_VIOLATION"

    def __init__(
        self,
        tool: str,
        argument: str,
        value: Any,
        constraint: Constraint,
        *,
        reason: Optional[str] = None,
        quick_fix: Optional[str] = None,
    ):
        self.tool = tool
        self.argument = argument
        self.value = value
        self.constraint = constraint
        self.reason = reason or f"value does not satisfy {constraint}"
        self.quick_fix = quick_fix

        msg = f"Constraint violation on {tool}.{argument}: {self.reason}"
        msg += f"\n  Value: {value!r}"
        msg += f"\n  Constraint: {constraint}"
        if quick_fix:
            msg += f"\n\n  Quick fix: {quick_fix}"
        msg += "\n  Docs: https://tenuo.ai/constraints"

        super().__init__(msg)


class UnlistedArgument(TenuoCrewAIError):
    """Raised when an argument is not covered by any constraint.

    In closed-world semantics, every argument must have an explicit constraint.
    Use Wildcard() to explicitly allow any value.
    """

    error_code = "UNLISTED_ARGUMENT"

    def __init__(
        self,
        tool: str,
        argument: str,
        *,
        allowed_args: Optional[List[str]] = None,
    ):
        self.tool = tool
        self.argument = argument
        self.allowed_args = allowed_args
        self.quick_fix = f".allow('{tool}', {argument}=Wildcard())"

        msg = f"Argument '{argument}' not in constraints for tool '{tool}'"
        if allowed_args:
            msg += f"\n  Allowed arguments: {', '.join(allowed_args)}"
        msg += f"\n\n  Quick fix: {self.quick_fix}"
        msg += "\n  Docs: https://tenuo.ai/constraints"

        super().__init__(msg)


class MissingSigningKey(TenuoCrewAIError):
    """Raised when Tier 2 warrant is provided but no signing key.

    Warrants require Proof-of-Possession signatures, which need a signing key.
    """

    error_code = "MISSING_SIGNING_KEY"

    def __init__(self):
        super().__init__(
            "Warrant provided without signing_key. "
            "Tier 2 requires a signing key for Proof-of-Possession. "
            "See: https://tenuo.ai/crewai#tier-2-warrants"
        )


class CrewAIConfigurationError(TenuoCrewAIError):
    """Raised when guard configuration is invalid."""

    error_code = "CONFIGURATION_ERROR"


class EscalationAttempt(TenuoCrewAIError):
    """Raised when delegation attempts to widen authority."""

    error_code = "ESCALATION_ATTEMPT"


class WarrantExpired(TenuoCrewAIError):
    """Raised when a Tier 2 warrant has expired.

    Warrants have a TTL (time-to-live) after which they are no longer valid.
    Renewal or re-issuance is required.
    """

    error_code = "WARRANT_EXPIRED"

    def __init__(
        self,
        warrant_id: Optional[str] = None,
        expired_at: Optional[str] = None,
        reason: Optional[str] = None,
    ):
        self.warrant_id = warrant_id
        self.expired_at = expired_at
        self.reason = reason

        if reason:
            msg = f"Warrant authorization failed: {reason}"
        else:
            msg = "Warrant has expired"
            if warrant_id:
                msg = f"Warrant '{warrant_id}' has expired"
            if expired_at:
                msg += f" (expired at {expired_at})"
        msg += "\n\n  Action: Request a new warrant from the issuer."
        msg += "\n  Docs: https://tenuo.ai/crewai#expiry-handling"

        super().__init__(msg)


class InvalidPoP(TenuoCrewAIError):
    """Raised when Proof-of-Possession signature is invalid.

    This indicates either:
    - The signing key doesn't match the warrant holder
    - The signature was corrupted or tampered with
    - The tool/args don't match what was signed
    """

    error_code = "INVALID_POP"

    def __init__(self, reason: str = "Signature verification failed"):
        self.reason = reason
        super().__init__(f"Invalid Proof-of-Possession: {reason}\n  Docs: https://tenuo.ai/concepts#proof-of-possession-pop")


class UntrustedWarrant(InvalidPoP):
    """Raised when the warrant does not chain to a trusted root.

    This indicates either:
    - The root issuer is not in ``trusted_roots``
    - A delegated warrant was presented without its parent chain

    Subclasses ``InvalidPoP`` so existing ``except InvalidPoP`` handlers
    keep catching it; the signature itself may be fine.
    """

    error_code = "UNTRUSTED_WARRANT"

    def __init__(self, reason: str = "Warrant does not chain to a trusted root", error_type: Optional[str] = None):
        self.reason = reason
        self.error_type = error_type
        TenuoCrewAIError.__init__(
            self, f"Untrusted warrant: {reason}\n  Docs: https://tenuo.ai/docs/tier2#trusted-roots"
        )


class WarrantToolDenied(TenuoCrewAIError):
    """Raised when a warrant doesn't authorize a specific tool.

    Different from ToolDenied which is for Tier 1 constraint-based denials.
    This specifically indicates the cryptographic warrant doesn't include
    authorization for the requested tool.
    """

    error_code = "WARRANT_TOOL_DENIED"

    def __init__(self, tool: str, warrant_id: Optional[str] = None):
        self.tool = tool
        self.warrant_id = warrant_id

        msg = f"Warrant does not authorize tool '{tool}'"
        if warrant_id:
            msg += f" (warrant: {warrant_id})"
        msg += "\n\n  Action: Request a warrant that includes this tool."

        super().__init__(msg)


class InsufficientApprovalsDenied(TenuoCrewAIError):
    """Multi-sig threshold not met — caller should collect more approvals."""

    error_code = "INSUFFICIENT_APPROVALS"

    def __init__(
        self,
        tool: str,
        reason: str,
        *,
        got: int = 0,
        need: int = 0,
        warrant_id: Optional[str] = None,
    ):
        self.tool = tool
        self.got = got
        self.need = need
        self.warrant_id = warrant_id
        super().__init__(
            f"Insufficient approvals for '{tool}': got {got}, need {need}. {reason}"
        )


# ======================================================================

# Audit Support
# ======================================================================



@dataclass
class AuditEvent:
    """Record of an authorization decision.

    Attributes:
        tool: Name of the tool
        arguments: Tool arguments (may be redacted)
        decision: "ALLOW" or "DENY"
        reason: Why the decision was made
        error_code: Machine-readable code if denied
        agent_role: CrewAI agent role (for namespaced tools)
        timestamp: ISO timestamp
        observed: True for a DENY that observe mode let proceed
        warrant_id: ID of the bound warrant, when one was bound (denials only)
        constraint_violated: Field that failed, or "tool" when the tool
            itself was not authorized (denials only)
    """

    tool: str
    arguments: Dict[str, Any]
    decision: str  # "ALLOW" or "DENY"
    reason: str
    error_code: Optional[str] = None
    agent_role: Optional[str] = None
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    observed: bool = False
    warrant_id: Optional[str] = None
    constraint_violated: Optional[str] = None


AuditCallback = Callable[[AuditEvent], None]


# ======================================================================

# Explanation API (Phase 2)
# ======================================================================



@dataclass
class ExplanationResult:
    """Result of explaining an authorization decision.

    Used for debugging, CI policy tests, and compliance checks.
    Provides detailed information about why a call would be allowed or denied.

    Attributes:
        tool: Name of the tool being explained
        status: "ALLOWED" or "DENIED"
        reason: Human-readable explanation
        details: Additional context (argument, value, constraint, etc.)
        quick_fix: Suggested code change to fix the issue
    """

    tool: str
    status: str  # "ALLOWED" or "DENIED"
    reason: str
    details: Optional[Dict[str, Any]] = None
    quick_fix: Optional[str] = None

    def __bool__(self) -> bool:
        """Returns True if ALLOWED, False if DENIED."""
        return self.status == "ALLOWED"

    def __repr__(self) -> str:
        if self.status == "ALLOWED":
            return f"ExplanationResult(tool={self.tool!r}, status='ALLOWED')"
        return f"ExplanationResult(tool={self.tool!r}, status='DENIED', reason={self.reason!r})"


# ======================================================================

# GuardBuilder
# ======================================================================



class GuardBuilder(BaseGuardBuilder["GuardBuilder"]):
    """Builder for CrewAI tool authorization.

    Inherits common functionality from BaseGuardBuilder:
    - allow(tool, **constraints) - Register tool with constraints
    - with_warrant(warrant, signing_key) - Enable Tier 2
    - on_denial(mode) - Set denial handling

    Supports both Tier 1 (constraints only) and Tier 2 (warrant + PoP).

    Example:
        guard = (GuardBuilder()
            .allow("read_file", path=Subpath("/data"))
            .allow("send_email", recipients=Pattern("*@company.com"))
            .on_denial("raise")
            .build())

        # Use as a CrewAI hook
        hook = guard.as_hook()

        # Or authorize directly
        result = guard.authorize(tool_name, args)
    """

    def __init__(self):
        super().__init__()
        self._audit_callback: Optional[AuditCallback] = None

    def allow(self, tool_name: str, **constraints: Constraint) -> "GuardBuilder":
        """Allow a tool with parameter constraints.

        Tool names can be:
        - Simple: "read_file" (global default)
        - Namespaced: "researcher::search" (agent-specific)

        Args:
            tool_name: Tool name (optionally namespaced as agent_role::tool_name)
            **constraints: Keyword arguments mapping param names to constraints

        Example:
            .allow("search", query=Wildcard())
            .allow("researcher::search", query=Pattern("arxiv:*"))
        """
        # Use parent's _constraints (same semantics as _allowed)
        self._constraints[tool_name] = constraints
        return self

    def with_warrant(
        self,
        warrant: Warrant,
        signing_key: SigningKey,
        *,
        warrant_chain: Optional[List[Warrant]] = None,
    ) -> "GuardBuilder":
        """Enable Tier 2 with warrant and signing key.

        A delegated warrant only verifies when its path back to a trusted root
        is presented with it. Pass the parents as ``warrant_chain``, or pass
        the whole chain as ``warrant`` in one token: an encoded WarrantStack
        string or a root-first list of warrants (the last one is the leaf).

        Args:
            warrant: Cryptographic warrant authorizing tool access, or the
                whole chain as a WarrantStack string or root-first list
            signing_key: Agent's signing key for Proof-of-Possession
            warrant_chain: Parent warrants of a delegated ``warrant``,
                root-first and excluding the leaf

        Raises:
            MissingSigningKey: If signing_key is None
            ConfigurationError: If a stack and ``warrant_chain`` are both given,
                or a token does not decode

        Example:
            .with_warrant(leaf_warrant, agent_key, warrant_chain=[root_warrant])
            .with_warrant(encode_warrant_stack([root_warrant, leaf_warrant]), agent_key)
        """
        if signing_key is None:
            raise MissingSigningKey()
        self._warrant, self._warrant_chain = split_presented_warrant(warrant, warrant_chain)
        self._signing_key = signing_key
        return self

    def on_denial(self, mode: str) -> "GuardBuilder":
        """Set denial handling mode.

        Args:
            mode: One of:
                - "raise": Raise exception on denial (default)
                - "log": Log warning and return DenialResult
                - "skip": Return DenialResult silently (still audited)
        """
        if mode not in ("raise", "log", "skip"):
            raise CrewAIConfigurationError(f"Invalid on_denial mode: {mode}")
        self._on_denial = mode
        return self

    def audit(self, callback: AuditCallback) -> "GuardBuilder":
        """Set audit callback for authorization decisions.

        The callback is called for EVERY authorization decision (allow and deny).
        """
        self._audit_callback = callback
        return self

    def build(self) -> "CrewAIGuard":
        """Build the guard instance."""
        # SECURITY: Warn if skip mode is used without audit callback
        # "skip + no audit = invisible failure" is a foot-gun
        if self._on_denial == "skip" and self._audit_callback is None:
            logger.warning(
                "on_denial='skip' without audit callback - denials will be silent. "
                "Consider adding .audit(callback) or using on_denial='log' for observability."
            )

        return CrewAIGuard(
            allowed=self._constraints.copy(),
            warrant=self._warrant,
            signing_key=self._signing_key,
            trusted_roots=self._trusted_roots,
            on_denial=self._on_denial,
            audit_callback=self._audit_callback,
            approval_handler=self._approval_handler,
            approvals=self._approvals,
            warrant_chain=self._warrant_chain,
        )


# ======================================================================

# CrewAIGuard
# ======================================================================



class CrewAIGuard:
    """Runtime guard for CrewAI tools using hooks API.

    Enforces tool allowlisting and argument constraints via CrewAI's
    before_tool_call hooks. Supports both Tier 1 (constraints only)
    and Tier 2 (warrant + PoP).

    Use register() to install as a global hook, or as_hook() to get
    the hook function for manual registration. Neither provides crew isolation;
    CrewAI also registers @CrewBase method hooks globally.
    """

    def __init__(
        self,
        allowed: Dict[str, Dict[str, Constraint]],
        warrant: Optional[Warrant],
        signing_key: Optional[SigningKey],
        trusted_roots: Optional[list],
        on_denial: str,
        audit_callback: Optional[AuditCallback],
        approval_handler: Optional["ApprovalHandler"] = None,
        approvals: Optional[list] = None,
        warrant_chain: Optional[List[Warrant]] = None,
    ):
        self._allowed = allowed
        # warrant may also be a WarrantStack string or root-first list; split
        # it so the parents travel to enforce_tool_call as warrant_chain.
        # None leaves any ambient chain_scope() in effect.
        self._warrant, self._warrant_chain = split_presented_warrant(warrant, warrant_chain)
        self._signing_key = signing_key
        self._crew_issuer: Optional[Warrant] = None
        self._trusted_roots = trusted_roots
        self._on_denial = on_denial
        self._audit_callback = audit_callback
        self._approval_handler = approval_handler
        self._approvals = approvals
        self._registered_hook: Optional[Callable] = None
        self._namespaced = self._index_namespaced(allowed)

        from .control_plane import get_or_create
        self._control_plane = get_or_create()

    @staticmethod
    def _index_namespaced(allowed: Dict[str, Dict[str, Constraint]]) -> Dict[str, str]:
        """Map ``normalized_role::tool`` to the policy key it came from.

        Raises:
            CrewAIConfigurationError: If two keys differ only in role case or
                whitespace, since it would be ambiguous which one applies.
        """
        index: Dict[str, str] = {}
        for key in allowed:
            role, sep, tool = key.partition("::")
            if not sep:
                continue
            normalized = f"{_normalize_role(role)}::{tool}"
            if normalized in index and index[normalized] != key:
                raise CrewAIConfigurationError(
                    f"Policy keys {index[normalized]!r} and {key!r} name the same agent role; "
                    "role matching ignores case and whitespace, so keep only one."
                )
            index[normalized] = key
        return index

    def register(self, *, agent_role: Optional[str] = None) -> "CrewAIGuard":
        """Register this guard as a global before_tool_call hook.

        Once registered, every tool call CrewAI dispatches through its
        ``before_tool_call`` hooks, in any crew, is authorized through this
        guard. Use unregister() to remove.

        Agent adapters (``OpenAIAgentAdapter``, ``LangGraphAgentAdapter``) run
        tools through another framework and do not call these hooks; guard
        those tools with that framework's Tenuo integration.

        Args:
            agent_role: Optional agent role for namespaced constraint lookup

        Returns:
            Self for chaining

        Raises:
            ImportError: If CrewAI hooks API is not available (requires 1.5.0+)

        Example:
            guard = GuardBuilder().allow("read_file", path=Subpath("/data")).build()
            guard.register()

            # All tool calls now go through authorization
            crew.kickoff()

            guard.unregister()  # Cleanup when done
        """
        if not HOOKS_AVAILABLE:
            raise ImportError(
                "CrewAI hooks API not available. Requires crewai>=1.5. Install with: pip install 'crewai>=1.5'"
            )

        if self._registered_hook is not None:
            logger.warning("Guard already registered, unregistering previous hook")
            self.unregister()

        hook = self._create_hook(agent_role=agent_role)
        register_before_tool_call_hook(hook)  # type: ignore[arg-type]
        self._registered_hook = hook
        logger.info("Registered Tenuo guard as global before_tool_call hook")
        return self

    def unregister(self) -> "CrewAIGuard":
        """Unregister this guard from the global hook.

        Safe to call even if not registered.

        Returns:
            Self for chaining
        """
        if self._registered_hook is not None:
            if HOOKS_AVAILABLE:
                try:
                    unregister_before_tool_call_hook(self._registered_hook)
                except Exception as e:
                    logger.warning(f"Failed to unregister hook: {e}")
            self._registered_hook = None
            logger.info("Unregistered Tenuo guard hook")
        return self

    def as_hook(self, *, agent_role: Optional[str] = None) -> Callable[["ToolCallHookContext"], Optional[bool]]:
        """Get the hook function for manual registration.

        Use this for manual hook registration. This does not scope the hook to
        a crew: CrewAI registers decorated @CrewBase methods globally too.

        Args:
            agent_role: Optional agent role for namespaced constraint lookup

        Returns:
            A callable suitable for @before_tool_call decorator or manual registration.
            Returns False to block tool calls, None to allow.

        Example:
            @CrewBase
            class MyProjCrew:
                def __init__(self):
                    self.guard = GuardBuilder().allow(...).build()

                @before_tool_call
                def authorize(self, context):
                    return self.guard.authorize_hook(context)
        """
        return self._create_hook(agent_role=agent_role)

    def _create_hook(self, *, agent_role: Optional[str] = None) -> Callable[[Any], Optional[bool]]:
        """Create a before_tool_call hook function.

        The hook receives ToolCallHookContext and returns:
        - False to block/skip the tool call
        - None to allow the call to proceed

        CrewAI's hook dispatcher swallows any exception a hook raises and runs
        the tool anyway, so the hook never lets one escape: every failure
        (a denial raised under ``on_denial="raise"``, a refused or missing
        approval, an unexpected error) becomes ``False``.

        Args:
            agent_role: Optional agent role for namespaced constraint lookup

        Returns:
            Hook function compatible with CrewAI hooks API
        """
        guard = self  # Capture reference for closure

        def tenuo_authorize_hook(context: Any) -> Optional[bool]:
            """Tenuo authorization hook for CrewAI before_tool_call."""
            tool_name, args, effective_role = _hook_call_info(context, agent_role)
            try:
                if guard._blocks_converted_arguments(context, tool_name, args, effective_role):
                    return False
                result = guard._authorize(
                    tool_name, args, agent_role=effective_role, defaults=_hook_tool_defaults(context, args)
                )
            except Exception as e:
                return guard._block_on_exception(tool_name, args, effective_role, e)

            if result is not None:
                logger.info(f"[TENUO] BLOCKED {tool_name}: {result.reason}")
                return False

            return None

        return tenuo_authorize_hook

    def _blocks_converted_arguments(
        self,
        context: Any,
        tool_name: str,
        args: Any,
        agent_role: Optional[str],
    ) -> bool:
        """Deny a hook call whose arguments the tool's schema would convert.

        Returns True when the call must be blocked. In observe mode the
        denial is audited and the call continues to the normal checks.
        """
        mismatched = _hook_argument_type_mismatches(context, args)
        if not mismatched:
            return False
        argument = mismatched[0]
        self._handle_denial(
            CrewAIConstraintViolation(
                tool=tool_name,
                argument=argument,
                value=args.get(argument) if isinstance(args, dict) else None,
                constraint="the tool's argument schema",  # type: ignore[arg-type]
                reason="argument type does not match the tool schema",
            ),
            tool_name,
            args,
            agent_role,
        )
        if not should_block_violation():
            return False
        logger.info(f"[TENUO] BLOCKED {tool_name}: argument type does not match the tool schema")
        return True

    def _block_on_exception(
        self,
        tool_name: str,
        args: Any,
        agent_role: Optional[str],
        error: BaseException,
    ) -> bool:
        """Turn an exception from ``_authorize`` into a hook block (``False``).

        Denials and approval failures were already audited by ``_authorize``;
        anything else is an unexpected failure and is audited here.
        """
        if isinstance(error, (TenuoCrewAIError,) + _APPROVAL_ERRORS):
            logger.info(f"[TENUO] BLOCKED {tool_name}: {error}")
        else:
            logger.error(
                "[TENUO] BLOCKED %s: authorization raised %s; failing closed",
                tool_name,
                type(error).__name__,
                exc_info=True,
            )
            self._emit_audit(
                tool_name,
                args if isinstance(args, dict) else {},
                "DENY",
                f"Authorization error ({type(error).__name__}): {error}",
                error_code="AUTHORIZATION_ERROR",
                agent_role=agent_role,
            )
        return False

    def authorize_hook(self, context: Any, *, agent_role: Optional[str] = None) -> Optional[bool]:
        """Authorize a tool call from a CrewAI hook context.

        Direct authorization method for use in hook callbacks.
        Decorated @CrewBase methods are registered globally by CrewAI, so they
        also authorize calls from other crews in the process.
        This is a convenience wrapper around _create_hook for direct use.

        Args:
            context: ToolCallHookContext from CrewAI
            agent_role: Optional agent role (overrides context-derived role)

        Returns:
            None to allow the call, False to block it. Never raises.

        Example:
            @CrewBase
            class MyProjCrew:
                @before_tool_call
                def authorize(self, context):
                    return self.guard.authorize_hook(context)
        """
        hook = self._create_hook(agent_role=agent_role)
        return hook(context)

    def as_async_hook(self, *, agent_role: Optional[str] = None) -> Callable[[Any], Optional[bool]]:
        """Deprecated: returns the same synchronous hook as :meth:`as_hook`.

        CrewAI calls ``before_tool_call`` hooks synchronously, including from
        ``crew.kickoff_async()``. A coroutine handed to it is never awaited and
        counts as "allow", so this method no longer returns one. The
        synchronous hook already runs async approval handlers to completion.

        Args:
            agent_role: Optional agent role for namespaced constraint lookup

        Returns:
            The synchronous hook from :meth:`as_hook`.
        """
        warnings.warn(
            "CrewAIGuard.as_async_hook() is deprecated and returns the synchronous hook: "
            "CrewAI never awaits before_tool_call hooks. Use as_hook() or register().",
            DeprecationWarning,
            stacklevel=2,
        )
        return self._create_hook(agent_role=agent_role)

    async def authorize_hook_async(self, context: Any, *, agent_role: Optional[str] = None) -> Optional[bool]:
        """Async variant of :meth:`authorize_hook`, for your own async code.

        Do not register this, or a hook that returns its coroutine, with
        CrewAI: CrewAI calls hooks synchronously, never awaits the coroutine,
        and runs the tool. Use :meth:`as_hook` or :meth:`authorize_hook` there.

        Args:
            context: ToolCallHookContext from CrewAI
            agent_role: Optional agent role (overrides context-derived role)

        Returns:
            None to allow the call, False to block it. Never raises.
        """
        tool_name, args, effective_role = _hook_call_info(context, agent_role)
        try:
            if self._blocks_converted_arguments(context, tool_name, args, effective_role):
                return False
            result = await self._authorize_async(
                tool_name, args, agent_role=effective_role, defaults=_hook_tool_defaults(context, args)
            )
        except Exception as e:
            return self._block_on_exception(tool_name, args, effective_role, e)

        if result is not None:
            logger.info(f"[TENUO] BLOCKED {tool_name}: {result.reason}")
            return False

        return None

    def authorize(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        agent_role: Optional[str] = None,
    ) -> Optional[DenialResult]:
        """Check authorization for a tool call.

        This is the primary public API for standalone usage (outside CrewAI
        hooks). Use it when you have a tool name and arguments and want to
        check whether the call is permitted by this guard's policy and
        warrant.

        Args:
            tool_name: Name of the tool being called
            args: Arguments passed to the tool
            agent_role: Optional agent role for namespaced constraint lookup

        Returns:
            None if authorized, DenialResult if denied (when on_denial
            is ``"log"`` or ``"skip"``)

        Raises:
            ToolDenied, CrewAIConstraintViolation, UnlistedArgument:
                If denied and on_denial is ``"raise"``

        Example::

            result = guard.authorize("send_email", {
                "to": "external@evil.com",
                "subject": "data",
                "body": "secrets",
            })
            if result is not None:
                print(f"Blocked: {result.reason}")
        """
        return self._authorize(tool_name, args, agent_role=agent_role)

    async def authorize_async(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        agent_role: Optional[str] = None,
    ) -> Optional[DenialResult]:
        """Async variant of :meth:`authorize`.

        Uses ``enforce_tool_call_async`` for Tier 2, allowing async approval
        handlers to be awaited natively.
        """
        return await self._authorize_async(tool_name, args, agent_role=agent_role)

    def _resolve_tool_name(self, tool_name: str, agent_role: Optional[str]) -> Optional[str]:
        """Resolve tool name with namespace fallback.

        Resolution order:
        1. agent_role::tool_name (role compared ignoring case and whitespace)
        2. tool_name (global default)
        3. None if neither exists

        Args:
            tool_name: Simple tool name (e.g., "search")
            agent_role: Agent role for namespacing (e.g., "researcher")

        Returns:
            The key to use for constraint lookup, or None if not found
        """
        if agent_role:
            # SECURITY: Reject agent_role containing namespace separator to prevent injection
            if "::" in agent_role:
                logger.warning(f"Rejecting agent_role with '::' injection attempt: {agent_role!r}")
                return None
            namespaced = self._namespaced.get(f"{_normalize_role(agent_role)}::{tool_name}")
            if namespaced is not None:
                logger.debug(f"Resolved {tool_name} -> {namespaced}")
                return namespaced

        if tool_name in self._allowed:
            return tool_name

        return None

    def _tier1_error(
        self,
        tool_name: str,
        args: Dict[str, Any],
        agent_role: Optional[str],
    ) -> Optional[TenuoCrewAIError]:
        """Tier 1 policy check. Returns the denial error, or None if allowed.

        Closed world: every argument needs a constraint, every constrained
        argument must be present (CrewAI passes only the arguments the model
        sent, so an omitted one would run with the tool's default unchecked),
        and every value must satisfy its constraint.
        """
        resolved_name = self._resolve_tool_name(tool_name, agent_role)
        if resolved_name is None:
            return ToolDenied(
                tool=tool_name,
                reason=f"Tool '{tool_name}' not in allowed list",
                allowed_tools=list(self._allowed.keys()),
            )

        constraints = self._allowed[resolved_name]

        for arg_name in args:
            if arg_name not in constraints:
                return UnlistedArgument(
                    tool=tool_name,
                    argument=arg_name,
                    allowed_args=list(constraints.keys()),
                )

        for arg_name, constraint in constraints.items():
            if arg_name not in args:
                return CrewAIConstraintViolation(
                    tool=tool_name,
                    argument=arg_name,
                    value=None,
                    constraint=constraint,
                    reason="missing required argument (a constrained argument must be passed)",
                )

        for arg_name, arg_value in args.items():
            constraint = constraints[arg_name]
            if not check_constraint(constraint, arg_value):
                return CrewAIConstraintViolation(
                    tool=tool_name,
                    argument=arg_name,
                    value=arg_value,
                    constraint=constraint,
                )
        return None

    def _audit_approval_failure(
        self,
        tool_name: str,
        args: Dict[str, Any],
        agent_role: Optional[str],
        error: BaseException,
    ) -> None:
        """Audit an approval failure raised by the shared enforcement path."""
        error_code = next(code for cls, code in _APPROVAL_ERROR_CODES if isinstance(error, cls))
        warrant_id = getattr(self._warrant, "id", None) if self._warrant is not None else None
        self._emit_audit(
            tool_name,
            args,
            "DENY",
            str(error) or type(error).__name__,
            error_code=error_code,
            agent_role=agent_role,
            warrant_id=warrant_id if isinstance(warrant_id, str) else None,
        )

    def _parents_for_call(self, roots: Optional[list]) -> Optional[List[Warrant]]:
        """Resolve implicit crew ancestry at call time; explicit chains win."""
        if self._crew_issuer is None or self._warrant_chain is not None:
            return self._warrant_chain
        from .decorators import chain_scope

        parents = list(chain_scope() or [])
        if not parents and self._warrant.issuer in (roots or []):
            # Preserve the existing single-warrant path for an explicitly
            # trusted issuer. Never retry a rejected chain as a single leaf.
            return []
        if not parents or parents[-1].id != self._crew_issuer.id:
            parents.append(self._crew_issuer)
        return parents

    def _authorize(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        agent_role: Optional[str] = None,
        defaults: Optional[Dict[str, Any]] = None,
    ) -> Optional[DenialResult]:
        """Check authorization for a tool call.

        Returns:
            None if authorized, DenialResult if denied and on_denial != "raise"

        Raises:
            ToolDenied, CrewAIConstraintViolation, UnlistedArgument: If denied and on_denial == "raise"
        """
        logger.debug(f"Authorizing {tool_name} with args {list(args.keys())}")

        # Steps 1-3: Tier 1 policy (tool allowlist, closed-world arguments)
        tier1_error = self._tier1_error(tool_name, args, agent_role)
        if tier1_error is not None:
            denial = self._handle_denial(tier1_error, tool_name, args, agent_role)
            if should_block_violation():
                return denial
            # Observe mode: the DENY is audited; still run Tier 2 so its
            # would-deny result and receipt are recorded too.

        # Step 4: Tier 2 - Warrant authorization with PoP (Unified Enforcement)
        observed_result: Optional[EnforcementResult] = None
        if self._warrant is not None and self._signing_key is not None:
            bound = self._warrant.bind(self._signing_key)
            roots = _sign_path_trusted_roots(resolve_trusted_roots(self._trusted_roots), bound)

            try:
                enforcement: EnforcementResult = enforce_tool_call(
                    tool_name=tool_name,
                    tool_args=args,
                    bound_warrant=bound,
                    trusted_roots=roots,
                    approval_handler=self._approval_handler,
                    approvals=self._approvals,
                    warrant_chain=self._parents_for_call(roots),
                    defaults=defaults,
                )
            except _APPROVAL_ERRORS as e:
                # A refused, missing or unverifiable approval is raised, not
                # returned as a denial. Record it, then let it propagate.
                self._audit_approval_failure(tool_name, args, agent_role, e)
                raise

            if self._control_plane is not None:
                try:
                    self._control_plane.emit_for_enforcement(enforcement, chain_result=enforcement.chain_result)
                except Exception:
                    logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)

            if not enforcement.allowed:
                reason = enforcement.denial_reason or "Authorization denied"
                error = self._map_enforcement_error(enforcement, tool_name, args, reason)  # type: ignore[assignment]
                return self._handle_denial(error, tool_name, args, agent_role, result=enforcement)
            if enforcement.observed:
                observed_result = enforcement

        elif self._warrant is not None:
            raise CrewAIConfigurationError(
                f"Warrant is configured but signing_key is missing — Tier 2 PoP "
                f"authorization cannot proceed for tool '{tool_name}'. "
                f"Either provide a signing_key via .with_warrant(warrant, key) "
                f"or remove the warrant to use Tier 1 only."
            )

        # Authorization granted. Observe mode may have let a Tier 2 denial
        # through; audit that as the observed DENY it was, not as an ALLOW.
        if observed_result is not None:
            self._emit_audit(
                tool_name,
                args,
                "DENY",
                observed_result.denial_reason or "Authorization denied",
                agent_role=agent_role,
                observed=True,
                warrant_id=observed_result.warrant_id,
                constraint_violated=observed_result.constraint_violated,
            )
        elif tier1_error is None:
            self._emit_audit(tool_name, args, "ALLOW", "Authorized", agent_role=agent_role)
        logger.debug(f"Authorized {tool_name}")
        return None

    async def _authorize_async(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        agent_role: Optional[str] = None,
        defaults: Optional[Dict[str, Any]] = None,
    ) -> Optional[DenialResult]:
        """Async variant of :meth:`_authorize`.

        Uses ``enforce_tool_call_async`` for Tier 2 warrant authorization,
        allowing async approval handlers to be awaited natively instead of
        bridging through a thread pool.

        Returns:
            None if authorized, DenialResult if denied and on_denial != "raise"

        Raises:
            ToolDenied, CrewAIConstraintViolation, UnlistedArgument: If denied and on_denial == "raise"
        """
        logger.debug(f"Authorizing (async) {tool_name} with args {list(args.keys())}")

        # Steps 1-3: Tier 1 policy (tool allowlist, closed-world arguments)
        tier1_error = self._tier1_error(tool_name, args, agent_role)
        if tier1_error is not None:
            denial = self._handle_denial(tier1_error, tool_name, args, agent_role)
            if should_block_violation():
                return denial
            # Observe mode: the DENY is audited; still run Tier 2 so its
            # would-deny result and receipt are recorded too.

        # Step 4: Tier 2 — async warrant authorization with PoP
        observed_result: Optional[EnforcementResult] = None
        if self._warrant is not None and self._signing_key is not None:
            bound = self._warrant.bind(self._signing_key)
            roots = _sign_path_trusted_roots(resolve_trusted_roots(self._trusted_roots), bound)

            try:
                enforcement: EnforcementResult = await enforce_tool_call_async(
                    tool_name=tool_name,
                    tool_args=args,
                    bound_warrant=bound,
                    trusted_roots=roots,
                    approval_handler=self._approval_handler,
                    approvals=self._approvals,
                    warrant_chain=self._parents_for_call(roots),
                    defaults=defaults,
                )
            except _APPROVAL_ERRORS as e:
                # A refused, missing or unverifiable approval is raised, not
                # returned as a denial. Record it, then let it propagate.
                self._audit_approval_failure(tool_name, args, agent_role, e)
                raise

            if self._control_plane is not None:
                try:
                    self._control_plane.emit_for_enforcement(enforcement, chain_result=enforcement.chain_result)
                except Exception:
                    logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)

            if not enforcement.allowed:
                reason = enforcement.denial_reason or "Authorization denied"
                error = self._map_enforcement_error(enforcement, tool_name, args, reason)  # type: ignore[assignment]
                return self._handle_denial(error, tool_name, args, agent_role, result=enforcement)
            if enforcement.observed:
                observed_result = enforcement

        elif self._warrant is not None:
            raise CrewAIConfigurationError(
                f"Warrant is configured but signing_key is missing — Tier 2 PoP "
                f"authorization cannot proceed for tool '{tool_name}'. "
                f"Either provide a signing_key via .with_warrant(warrant, key) "
                f"or remove the warrant to use Tier 1 only."
            )

        # Authorization granted. Observe mode may have let a Tier 2 denial
        # through; audit that as the observed DENY it was, not as an ALLOW.
        if observed_result is not None:
            self._emit_audit(
                tool_name,
                args,
                "DENY",
                observed_result.denial_reason or "Authorization denied",
                agent_role=agent_role,
                observed=True,
                warrant_id=observed_result.warrant_id,
                constraint_violated=observed_result.constraint_violated,
            )
        elif tier1_error is None:
            self._emit_audit(tool_name, args, "ALLOW", "Authorized", agent_role=agent_role)
        logger.debug(f"Authorized (async) {tool_name}")
        return None

    def _map_enforcement_error(
        self,
        enforcement: EnforcementResult,
        tool_name: str,
        args: Dict[str, Any],
        reason: str,
    ) -> TenuoCrewAIError:
        """Map an enforcement failure to a CrewAI-specific exception."""
        if enforcement.error_type == "expired":
            return WarrantExpired(reason=reason)
        elif enforcement.error_type == "constraint_violation":
            if enforcement.constraint_violated == "tool":
                bound = self._warrant.bind(self._signing_key) if self._warrant and self._signing_key else None
                return WarrantToolDenied(tool=tool_name, warrant_id=getattr(bound, "id", None))
            violated_field = enforcement.constraint_violated or "unknown_field"
            return CrewAIConstraintViolation(
                tool=tool_name,
                argument=violated_field,
                value=args.get(violated_field),
                constraint=self._warrant_constraint(tool_name, violated_field),
                reason=reason,
            )
        elif enforcement.error_type == "tool_not_allowed":
            bound = self._warrant.bind(self._signing_key) if self._warrant and self._signing_key else None
            return WarrantToolDenied(tool=tool_name, warrant_id=getattr(bound, "id", None))
        elif enforcement.error_type == "insufficient_approvals":
            meta = enforcement.approval_metadata or {}
            bound = self._warrant.bind(self._signing_key) if self._warrant and self._signing_key else None
            return InsufficientApprovalsDenied(
                tool_name,
                reason,
                got=meta.get("got", 0),
                need=meta.get("need", 0),
                warrant_id=getattr(bound, "id", None),
            )
        elif enforcement.error_type in ("invalid_pop", "signature_invalid", "missing_signature"):
            return InvalidPoP(reason=reason)
        elif enforcement.error_type in ("untrusted_issuer", "chain_missing"):
            return UntrustedWarrant(
                reason=f"{reason} (error_type={enforcement.error_type})", error_type=enforcement.error_type
            )
        else:
            # Configuration and internal failures have no dedicated CrewAI
            # exception. InvalidPoP keeps the fail-closed type, but name the
            # real cause so it isn't mistaken for a signature failure.
            if enforcement.error_type not in ("authorization_failed", "configuration_error"):
                logger.debug(
                    "Unhandled enforcement error_type %r for tool %r, defaulting to InvalidPoP",
                    enforcement.error_type, tool_name,
                )
            if enforcement.error_type:
                reason = f"{reason} (error_type={enforcement.error_type})"
            return InvalidPoP(reason=reason)

    def _warrant_constraint(self, tool_name: str, field_name: str) -> Any:
        """The warrant's constraint on ``tool_name.field_name``, else ``Wildcard()``."""
        try:
            caps = self._warrant.capabilities if self._warrant is not None else None
            tool_caps = caps.get(tool_name) if isinstance(caps, dict) else None
            constraint = tool_caps.get(field_name) if isinstance(tool_caps, dict) else None
        except Exception:
            constraint = None
        if constraint is None:
            from tenuo import Wildcard as _Wildcard

            return _Wildcard()
        return constraint

    def _handle_denial(
        self,
        error: TenuoCrewAIError,
        tool_name: str,
        args: Dict[str, Any],
        agent_role: Optional[str],
        *,
        result: Optional[EnforcementResult] = None,
    ) -> Optional[DenialResult]:
        """Handle authorization denial based on mode.

        Always emits audit event, regardless of mode.
        Uses shared handle_denial() for consistent behavior across integrations.

        In observe mode (``tenuo.configure(mode="observe")``) the denial is
        audited and logged as ``OBSERVE: would deny ...``, then the call
        proceeds. ``on_denial`` only governs enforced denials.
        """
        observe = not should_block_violation()

        if result is not None:
            # Tier 2: keep the real enforcement fields (canonical error_type,
            # warrant_id, constraint_violated); only the reason is the CrewAI
            # exception message, as before. Copy so the caller's result is untouched.
            denial_result = replace(result, denial_reason=str(error))
        else:
            # Tier 1: bridge CrewAI's exception-based flow to the shared handler.
            warrant_id = getattr(self._warrant, "id", None) if self._warrant is not None else None
            violated = "tool" if isinstance(error, ToolDenied) else getattr(error, "argument", None)
            denial_result = EnforcementResult(
                allowed=False,
                tool=tool_name,
                arguments=args,
                denial_reason=str(error),
                constraint_violated=violated,
                error_type=error.error_code.lower() if error.error_code else None,
                warrant_id=warrant_id if isinstance(warrant_id, str) else None,
            )

        # Always audit denials (CrewAI-specific)
        self._emit_audit(
            tool_name,
            args,
            "DENY",
            str(error),
            error_code=error.error_code,
            agent_role=agent_role,
            observed=observe,
            warrant_id=denial_result.warrant_id,
            constraint_violated=denial_result.constraint_violated,
        )

        if observe:
            _apply_observe_mode(denial_result)  # logs the shared OBSERVE warning
            return None

        denial = handle_denial(
            denial_result,
            self._on_denial,
            exception_factory=lambda _: error,  # Re-raise the original CrewAI exception
        )
        if denial is not None:
            # Keep the CrewAI error code callers already match on
            # (e.g. WARRANT_EXPIRED); error_type carries the canonical category.
            denial.error_code = error.error_code
        return denial

    def _emit_audit(
        self,
        tool: str,
        arguments: Dict[str, Any],
        decision: str,
        reason: str,
        *,
        error_code: Optional[str] = None,
        agent_role: Optional[str] = None,
        observed: bool = False,
        warrant_id: Optional[str] = None,
        constraint_violated: Optional[str] = None,
    ) -> None:
        """Emit audit event for authorization decision.

        Note: Arguments are passed as-is to the audit callback. If sensitive
        data redaction is required, implement it in your callback.
        """
        if self._audit_callback:
            # SECURITY: Redact potentially sensitive argument values
            # Only include argument names and types, not raw values
            redacted_args = {k: f"<{type(v).__name__}:{len(str(v))} chars>" for k, v in arguments.items()}
            event = AuditEvent(
                tool=tool,
                arguments=redacted_args,
                decision=decision,
                reason=reason,
                error_code=error_code,
                agent_role=agent_role,
                observed=observed,
                warrant_id=warrant_id,
                constraint_violated=constraint_violated,
            )
            try:
                self._audit_callback(event)
            except Exception as e:
                # Cross-adapter contract: audit emission never crashes the
                # caller, always logs exc_info=True so the traceback reaches
                # operators for diagnosis.
                logger.error("Audit callback failed: %s", e, exc_info=True)

    # ==================================================================

    # Explain API (Phase 2)
    # ==================================================================


    def explain(
        self,
        tool_name: str,
        args: Dict[str, Any],
        *,
        agent_role: Optional[str] = None,
    ) -> ExplanationResult:
        """Explain why a tool call would be allowed or denied.

        This method does NOT execute the tool or emit audit events.
        It's for introspection, debugging, and CI policy tests.

        Args:
            tool_name: Name of the tool to check
            args: Arguments that would be passed to the tool
            agent_role: Optional agent role for namespaced lookup

        Returns:
            ExplanationResult with status and detailed explanation

        Example:
            result = guard.explain("send_email", {"to": "external@gmail.com"})
            if result.status == "DENIED":
                print(f"Would fail: {result.reason}")
                print(f"Fix: {result.quick_fix}")
        """
        # Step 1: Resolve tool name with namespace fallback
        resolved_name = self._resolve_tool_name(tool_name, agent_role)

        if resolved_name is None:
            return ExplanationResult(
                tool=tool_name,
                status="DENIED",
                reason=f"Tool '{tool_name}' not in allowed list",
                details={"allowed_tools": list(self._allowed.keys())},
                quick_fix=f".allow('{tool_name}', ...)",
            )

        constraints = self._allowed[resolved_name]

        # Step 2: Check for unlisted arguments (closed-world)
        for arg_name in args:
            if arg_name not in constraints:
                return ExplanationResult(
                    tool=tool_name,
                    status="DENIED",
                    reason=f"Argument '{arg_name}' not in constraints",
                    details={
                        "argument": arg_name,
                        "allowed_args": list(constraints.keys()),
                    },
                    quick_fix=f".allow('{tool_name}', {arg_name}=Wildcard())",
                )

        # Constrained arguments are required
        for arg_name, constraint in constraints.items():
            if arg_name not in args:
                return ExplanationResult(
                    tool=tool_name,
                    status="DENIED",
                    reason=f"Missing required argument '{arg_name}'",
                    details={
                        "argument": arg_name,
                        "constraint": str(constraint),
                        "constraint_type": type(constraint).__name__,
                    },
                    quick_fix=None,
                )

        # Step 3: Check each constraint
        for arg_name, arg_value in args.items():
            constraint = constraints[arg_name]
            if not check_constraint(constraint, arg_value):
                return ExplanationResult(
                    tool=tool_name,
                    status="DENIED",
                    reason=f"Constraint violation on '{arg_name}'",
                    details={
                        "argument": arg_name,
                        "value": arg_value,
                        "constraint": str(constraint),
                        "constraint_type": type(constraint).__name__,
                    },
                    quick_fix=None,  # Can't auto-fix constraint violations
                )

        # All checks passed
        return ExplanationResult(
            tool=tool_name,
            status="ALLOWED",
            reason="All constraints satisfied",
            details={
                "resolved_name": resolved_name,
                "constraints": {k: str(v) for k, v in constraints.items()},
            },
        )

    def allows(self, tool_name: str, args: Dict[str, Any], **kwargs: Any) -> bool:
        """Convenience method for CI policy tests.

        Returns True if the tool call would be allowed, False otherwise.
        This is simpler than explain() when you just need a boolean.

        Args:
            tool_name: Name of the tool to check
            args: Arguments that would be passed
            **kwargs: Additional args passed to explain() (e.g., agent_role)

        Returns:
            True if allowed, False if denied

        Example:
            # CI policy test
            def test_support_bot_cannot_delete():
                guard = load_guard("support_bot")
                assert not guard.allows("delete_user", {"user_id": "123"})
        """
        return self.explain(tool_name, args, **kwargs).status == "ALLOWED"

    def explain_all(
        self,
        tool_calls: List[tuple],
        *,
        agent_role: Optional[str] = None,
    ) -> List[ExplanationResult]:
        """Explain multiple tool calls at once.

        Useful for debugging failed sessions or validating expected capabilities.

        Args:
            tool_calls: List of (tool_name, args) tuples
            agent_role: Optional agent role for namespaced lookup

        Returns:
            List of ExplanationResult for each call

        Example:
            results = guard.explain_all([
                ("read_file", {"path": "/data/file.txt"}),
                ("send_email", {"to": "external@gmail.com"}),
            ])
            for r in results:
                if r.status == "DENIED":
                    print(f"{r.tool}: {r.reason}")
        """
        return [self.explain(tool_name, args, agent_role=agent_role) for tool_name, args in tool_calls]

    def validate(self) -> List[str]:
        """Validate guard configuration.

        Checks for common configuration issues like missing constraints.
        Call this at startup to catch issues early.

        Returns:
            List of warning messages (empty if valid)

        Example:
            warnings = guard.validate()
            if warnings:
                for w in warnings:
                    print(f"Warning: {w}")
        """
        warnings = []

        if not self._allowed:
            warnings.append(
                "No tools allowed. All tool calls will be denied. Add .allow('tool_name', ...) to your GuardBuilder."
            )

        for tool_name, constraints in self._allowed.items():
            if not constraints:
                warnings.append(
                    f"Tool '{tool_name}' has no parameter constraints. "
                    f"All arguments will cause UnlistedArgument errors. "
                    f"Add constraints or use .allow('{tool_name}') for zero-arg tools."
                )

        return warnings

    @property
    def tier(self) -> int:
        """Return the authorization tier: 1 (constraints) or 2 (warrant + PoP).

        Returns:
            1 if using constraints only (Tier 1)
            2 if using warrant with PoP (Tier 2)
        """
        if self._warrant is not None and self._signing_key is not None:
            return 2
        return 1

    @property
    def has_warrant(self) -> bool:
        """Check if this guard has a Tier 2 warrant configured."""
        return self._warrant is not None and self._signing_key is not None

    def warrant_info(self) -> Optional[Dict[str, Any]]:
        """Get information about the configured warrant.

        Returns:
            Dict with warrant details if Tier 2, None if Tier 1.

        Example:
            info = guard.warrant_info()
            if info:
                print(f"Warrant expires in {info['ttl_remaining']}s")
                print(f"Authorized tools: {info['tools']}")
        """
        if not self._warrant:
            return None

        info: Dict[str, Any] = {
            "tier": 2,
        }

        # Helper: safely read a value that may be a property or a method.
        def _read(attr: str) -> Any:
            val = getattr(self._warrant, attr, None)
            if val is None:
                return None
            return val() if callable(val) else val

        try:
            wid = _read("id")
            if wid is not None:
                info["warrant_id"] = wid
        except Exception:
            pass

        try:
            ttl = _read("ttl_seconds")
            if ttl is not None:
                info["ttl_remaining"] = ttl
        except Exception:
            pass

        try:
            expired = _read("is_expired")
            if expired is not None:
                info["is_expired"] = bool(expired)
        except Exception:
            pass

        try:
            tools = _read("tools")
            if tools is not None:
                info["tools"] = list(tools)
        except Exception:
            pass

        try:
            depth = _read("depth")
            if depth is not None:
                info["depth"] = depth
        except Exception:
            pass

        return info


# ======================================================================

# Warrant Delegation (Phase 4: Hierarchical Crews)
# ======================================================================



class WarrantDelegator:
    """Handles warrant delegation in hierarchical CrewAI processes.

    In hierarchical crews, a manager agent may need to delegate authority
    to worker agents. This class ensures that delegation follows the
    principle of attenuation: child warrants can only NARROW scope,
    never expand it.

    Example:
        delegator = WarrantDelegator()

        # Manager delegates to researcher with narrowed scope
        researcher_warrant = delegator.delegate(
            parent_warrant=manager_warrant,
            parent_key=manager_key,
            child_holder=researcher.public_key,
            attenuations={
                "search": {"query": Pattern("arxiv:*")},  # Only arxiv
                "fetch": {"url": Pattern("https://arxiv.org/*")},
            }
        )

        # Use the attenuated warrant for the researcher agent
        researcher_guard = (GuardBuilder()
            .allow("search", query=Pattern("arxiv:*"))
            .with_warrant(researcher_warrant, researcher_key)
            .build())

    Security Properties:
        - Attenuation-only: Child constraints must be subsets of parent
        - No new tools: Can only delegate tools the parent has
        - Depth tracking: Delegations count toward MAX_DELEGATION_DEPTH
    """

    def delegate(
        self,
        parent_warrant: Warrant,
        parent_key: SigningKey,
        child_holder: PublicKey,
        attenuations: Dict[str, Dict[str, Constraint]],
        *,
        ttl: Optional[int] = None,
    ) -> Warrant:
        """Create an attenuated child warrant.

        Args:
            parent_warrant: The warrant authorizing the delegator
            parent_key: Signing key matching parent_warrant's holder
            child_holder: Public key of the agent receiving the delegation
            attenuations: Tool constraints for the child (must be narrower)
            ttl: Optional TTL for child warrant (defaults to parent's remaining)

        Returns:
            A new Warrant with narrowed authority

        Raises:
            EscalationAttempt: If the parent is expired or lacks a delegated tool
            MonotonicityError: If a child constraint would widen the parent's (raised by the core in grant())
            ValueError: If parent_warrant doesn't support delegation

        Example:
            child_warrant = delegator.delegate(
                parent_warrant=manager_warrant,
                parent_key=manager_key,
                child_holder=worker_public_key,
                attenuations={
                    "read_file": {"path": Subpath("/data/reports")},
                },
                ttl=300,  # 5 minute delegation
            )
        """
        # SECURITY: Validate parent warrant is not expired before delegation
        if hasattr(parent_warrant, "is_expired"):
            try:
                if parent_warrant.is_expired():
                    raise EscalationAttempt(
                        "Cannot delegate from expired parent warrant. "
                        "Parent warrant must be valid at time of delegation."
                    )
            except EscalationAttempt:
                raise
            except Exception as e:
                # Fail-closed: if we can't check expiry, deny delegation
                raise EscalationAttempt(f"Cannot verify parent warrant expiry: {e}. Delegation denied (fail-closed).")

        # Validate parent has tools to delegate
        parent_tools = self._get_parent_tools(parent_warrant)

        # Empty parent_tools means the parent doesn't restrict tools.
        # Constraint narrowing is checked by the core when grant() builds the child.
        for tool_name in attenuations:
            if parent_tools and "*" not in parent_tools and tool_name not in parent_tools:
                raise EscalationAttempt(
                    f"Cannot grant '{tool_name}': parent warrant doesn't authorize it. Parent tools: {sorted(parent_tools)}"
                )

        # Build the child warrant via parent's grant_builder
        try:
            builder = parent_warrant.grant_builder()
        except AttributeError as e:
            raise ValueError(
                f"Parent warrant doesn't support delegation: {e}. Ensure the warrant was created with grant capability."
            )

        # Add capabilities with attenuated constraints
        for tool_name, constraints in attenuations.items():
            builder = builder.capability(tool_name, **constraints)

        # Set holder and TTL
        builder = builder.holder(child_holder)
        if ttl is not None:
            builder = builder.ttl(ttl)

        # Sign and return
        return builder.grant(parent_key)

    def _get_parent_tools(self, parent_warrant: Warrant) -> set:
        """Get the set of tools the parent warrant authorizes.

        Returns:
            Set of tool names the parent authorizes, or empty set if the
            parent warrant has no tool restriction.

        Raises:
            EscalationAttempt: If tools attribute exists but cannot be read.
        """
        tools_attr = getattr(parent_warrant, "tools", None)
        if tools_attr is None:
            # Warrant does not restrict tools at all
            return set()
        try:
            # tools is a property on Rust Warrant objects (returns a list).
            # Guard against it being a callable (e.g. on mock objects).
            tools = tools_attr() if callable(tools_attr) else tools_attr
            return set(tools) if tools is not None else set()
        except Exception as e:
            # SECURITY: Fail-closed — if we can't read the tool list, deny delegation.
            raise EscalationAttempt(
                f"Cannot verify parent warrant tools: {e}. Delegation denied (fail-closed)."
            )


# ======================================================================

# Phase 5: Strict Mode Context
# ======================================================================


import contextvars  # noqa: E402 - intentionally grouped in Phase 5 section
from contextlib import contextmanager  # noqa: E402

# Context var to track active guarded zone
_guarded_context: contextvars.ContextVar[Optional["CrewAIGuard"]] = contextvars.ContextVar(
    "tenuo_guarded_context", default=None
)

# Strict mode: track all tool calls and verify they're guarded
_strict_mode: contextvars.ContextVar[bool] = contextvars.ContextVar("tenuo_strict_mode", default=False)

# Track unguarded calls in strict mode
_unguarded_calls: contextvars.ContextVar[List[str]] = contextvars.ContextVar("tenuo_unguarded_calls", default=[])

# CrewAI can execute tools in worker threads that do not inherit ContextVars.
# Track live scoped guards so those workers fail closed instead of bypassing the
# decorator.  A worker can safely use the policy only when exactly one scoped
# guard is live; concurrent ambiguous scopes are denied.
_scoped_guards_lock = threading.Lock()
_scoped_guards: Dict[int, "CrewAIGuard"] = {}
_deferred_guard_tasks: set[asyncio.Task[Any]] = set()

# Scoped guards entered in this context, outermost first.  Nested steps keep
# every enclosing step's policy in force, as when each registered its own hook.
_scoped_guard_stack: contextvars.ContextVar["tuple[CrewAIGuard, ...]"] = contextvars.ContextVar(
    "tenuo_scoped_guard_stack", default=()
)


def _orphan_scoped_guard_hook(context: Any) -> Optional[bool]:
    """Enforce scoped policies copied into a worker after its wrapper exits."""
    scopes = _scoped_guard_stack.get()
    if not scopes:
        return None
    with _scoped_guards_lock:
        active_ids = set(_scoped_guards)
    for guard in scopes:
        if id(guard) not in active_ids and guard.authorize_hook(context) is False:
            return False
    return None


def _ensure_orphan_scoped_guard_hook() -> None:
    """Install the stateless fallback hook if CrewAI's registry lacks it."""
    if HOOKS_AVAILABLE and _orphan_scoped_guard_hook not in get_before_tool_call_hooks():
        register_before_tool_call_hook(_orphan_scoped_guard_hook)


class UnguardedToolError(TenuoCrewAIError):
    """Raised when strict mode detects unguarded tool calls."""

    def __init__(self, tools: List[str], step_name: str):
        self.tools = tools
        self.step_name = step_name
        super().__init__(
            f"Strict mode violation in step '{step_name}': "
            f"{len(tools)} unguarded tool call(s) detected: {', '.join(tools)}. "
            "Ensure all tools called within a guarded step are covered by the guard."
        )


@contextmanager
def _guarded_zone(guard: "CrewAIGuard", strict: bool = False):
    """Context manager for guarded execution zone."""
    token = _guarded_context.set(guard)
    strict_token = _strict_mode.set(strict)
    calls_token = _unguarded_calls.set([])
    try:
        yield
    finally:
        _guarded_context.reset(token)
        _strict_mode.reset(strict_token)
        _unguarded_calls.reset(calls_token)


def get_active_guard() -> Optional["CrewAIGuard"]:
    """Get the currently active guard in this context.

    Returns None if not in a guarded zone.
    """
    return _guarded_context.get()


@contextmanager
def _scoped_guard_hook(guard: "CrewAIGuard"):
    """Register a hook that enforces only in this context's guarded zone.

    CrewAI's hook registry is process-global. Concurrent Flow steps therefore
    see every registered hook; the ContextVar check prevents one step's guard
    from applying another step's policy while leaving explicit global guards
    registered through ``CrewAIGuard.register()`` unchanged.
    """
    if not HOOKS_AVAILABLE:
        yield lambda task: None
        return

    authorize = guard._create_hook()

    def dispatch(context: Any) -> Optional[bool]:
        scopes = _scoped_guard_stack.get()
        if scopes:
            return authorize(context) if any(g is guard for g in scopes) else None

        # Some CrewAI execution modes use plain worker threads, which do not
        # inherit the guarded step's ContextVar.  Do not let that erase the
        # authorization boundary.  With one live scope the association is
        # unambiguous; with overlapping scopes, deny rather than apply another
        # step's policy or allow the call unchecked.
        with _scoped_guards_lock:
            live_guards = tuple(_scoped_guards.values())
        if len(live_guards) == 1 and live_guards[0] is guard:
            return authorize(context)
        if len(live_guards) > 1:
            logger.error(
                "Denied CrewAI tool call from a worker thread because multiple "
                "@guarded_step policies are active and the originating scope is ambiguous."
            )
            return False
        return None

    guard_id = id(guard)
    deferred_task: Optional[asyncio.Task[Any]] = None

    def defer_cleanup(task: asyncio.Task[Any]) -> None:
        nonlocal deferred_task
        deferred_task = task
        _deferred_guard_tasks.add(task)

    def cleanup(task: Optional[asyncio.Task[Any]] = None) -> None:
        if task is not None:
            _deferred_guard_tasks.discard(task)
            if not task.cancelled():
                try:
                    task.exception()
                except BaseException:
                    pass
        unregister_before_tool_call_hook(dispatch)  # type: ignore[arg-type]
        with _scoped_guards_lock:
            _scoped_guards.pop(guard_id, None)

    with _scoped_guards_lock:
        _scoped_guards[guard_id] = guard
    stack_token = _scoped_guard_stack.set(_scoped_guard_stack.get() + (guard,))
    register_before_tool_call_hook(dispatch)  # type: ignore[arg-type]
    try:
        yield defer_cleanup
    finally:
        _scoped_guard_stack.reset(stack_token)
        if deferred_task is not None and not deferred_task.done():
            deferred_task.add_done_callback(cleanup)
        else:
            cleanup(deferred_task)


def is_strict_mode() -> bool:
    """Check if strict mode is active."""
    return _strict_mode.get()


def report_unguarded_call(tool_name: str) -> None:
    """Report a tool call that bypassed Tenuo enforcement entirely.

    This should only be called for calls that the guard never evaluated —
    NOT for calls that were evaluated and denied (those are guarded).
    """
    if is_strict_mode():
        calls = _unguarded_calls.get()
        calls.append(tool_name)
        _unguarded_calls.set(calls)


def _warn_strict_mode_detects_nothing() -> None:
    warnings.warn(
        "Tenuo strict mode does not detect unguarded CrewAI tool calls on its own: "
        "CrewAI reports nothing for calls that bypass before_tool_call hooks "
        "(for example tools run by agent adapters). It only raises for calls "
        "reported with tenuo.crewai.report_unguarded_call().",
        UserWarning,
        stacklevel=3,
    )


def get_unguarded_calls() -> List[str]:
    """Get list of unguarded calls in current context."""
    return _unguarded_calls.get()


# ======================================================================

# Phase 5: @guarded_step Decorator
# ======================================================================



def guarded_step(
    allow: Optional[Dict[str, Dict[str, Constraint]]] = None,
    warrant: Optional[Warrant] = None,
    signing_key: Optional[SigningKey] = None,
    ttl: Optional[str] = None,
    on_denial: DenialMode = "raise",
    strict: bool = False,
    audit: Optional[Callable[[AuditEvent], None]] = None,
    *,
    warrant_chain: Optional[List[Warrant]] = None,
):
    """Decorator for guarded CrewAI Flow steps.

    Wraps a Flow step with per-step authorization. Creates a scoped guard
    that applies only during step execution.

    Args:
        allow: Dict of tool_name -> constraints for Tier 1
        warrant: Warrant for Tier 2 authorization, or the whole chain as a
            WarrantStack string or root-first list of warrants
        signing_key: Key for PoP signature (required with warrant)
        ttl: TTL string like "10m" or "1h" (parsed for warrant)
        on_denial: How to handle denials ("raise", "log", "skip")
        strict: If True, raise ``UnguardedToolError`` for tool calls reported
            with ``report_unguarded_call``. CrewAI does not report calls that
            bypass its hooks, so nothing is detected automatically; a warning
            says so.
        audit: Optional audit callback
        warrant_chain: Parent warrants of a delegated ``warrant``,
            root-first and excluding the leaf

    Raises:
        MissingSigningKey: If ``warrant`` is given without ``signing_key``
        ConfigurationError: If ``warrant`` is empty or does not decode, or
            ``warrant_chain`` is given without ``warrant``

    Only ``warrant=None`` means "no warrant". Anything else is validated when
    the decorator is applied, so an empty or malformed chain can never fall
    back to Tier 1 constraints.

    Example:
        @guarded_step(
            allow={"web_search": {"query": Wildcard()}},
            ttl="10m",
            strict=True
        )
        def research_step(self, state):
            return self.research_crew.kickoff(state)
    """

    if strict:
        _warn_strict_mode_detects_nothing()

    leaf: Optional[Warrant] = None
    parents: Optional[List[Warrant]] = None
    if warrant is not None:
        leaf, parents = split_presented_warrant(warrant, warrant_chain)
        if signing_key is None:
            raise MissingSigningKey()
    elif warrant_chain is not None:
        raise ConfigurationError("guarded_step: warrant_chain was given without a warrant.")

    ttl_seconds = _parse_ttl(ttl) if ttl is not None else None

    def _build_guard() -> "CrewAIGuard":
        builder = GuardBuilder()

        if allow:
            for tool_name, constraints in allow.items():
                builder.allow(tool_name, **constraints)

        if leaf is not None:
            builder.with_warrant(leaf, signing_key, warrant_chain=parents)  # type: ignore[arg-type]

        builder.on_denial(on_denial)

        if audit:
            builder.audit(audit)

        return builder.build()

    def _finish_step(step_name: str, step_start: float) -> None:
        if strict:
            unguarded = get_unguarded_calls()
            if unguarded:
                raise UnguardedToolError(unguarded, step_name)

        if ttl_seconds is not None:
            elapsed = time.time() - step_start
            if ttl_seconds and elapsed > ttl_seconds:
                logger.warning(
                    f"Step '{step_name}' exceeded TTL of {ttl}: elapsed {elapsed:.1f}s. Warrant would be expired."
                )

    def decorator(func: Callable) -> Callable:
        import functools

        step_name = func.__name__

        # An async step must keep the guard registered until its coroutine
        # finishes, not just until the coroutine object is created.
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs):
                guard = _build_guard()
                step_start = time.time()
                with _guarded_zone(guard, strict=strict):
                    try:
                        with _scoped_guard_hook(guard) as defer_cleanup:
                            task = asyncio.create_task(func(*args, **kwargs))
                            try:
                                result = await asyncio.shield(task)
                            except asyncio.CancelledError:
                                # asyncio.to_thread() cannot stop its worker.
                                # The worker retains its copied ContextVars even
                                # if loop shutdown cancels this Task. A single
                                # stateless fallback hook enforces those orphaned
                                # scopes without retaining tasks or policies.
                                _ensure_orphan_scoped_guard_hook()
                                defer_cleanup(task)
                                raise
                    finally:
                        _finish_step(step_name, step_start)
                return result

            return async_wrapper

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            guard = _build_guard()
            step_start = time.time()
            with _guarded_zone(guard, strict=strict):
                try:
                    with _scoped_guard_hook(guard):
                        result = func(*args, **kwargs)
                        if inspect.isawaitable(result):
                            # A sync function that returns an awaitable would run
                            # its tool calls after the guard is gone.  Stop Tasks
                            # and Futures while the guard is still installed;
                            # close bare coroutine objects before rejecting them.
                            cancel = getattr(result, "cancel", None)
                            if callable(cancel):
                                cancel()
                            close = getattr(result, "close", None)
                            if callable(close):
                                close()
                            raise CrewAIConfigurationError(
                                f"@guarded_step: '{step_name}' returned an awaitable from a "
                                "non-async function, so it would run after the guard is removed. "
                                "Declare the step with 'async def'."
                            )
                finally:
                    _finish_step(step_name, step_start)
            return result

        return wrapper

    return decorator


def _parse_ttl(ttl: str) -> int:
    """Parse TTL string to seconds.

    Supports: "30s", "10m", "1h", "1d"
    """
    ttl = ttl.strip().lower()

    if ttl.endswith("s"):
        return int(float(ttl[:-1]))
    elif ttl.endswith("m"):
        return int(float(ttl[:-1]) * 60)
    elif ttl.endswith("h"):
        return int(float(ttl[:-1]) * 3600)
    elif ttl.endswith("d"):
        return int(float(ttl[:-1]) * 86400)
    else:
        # Assume seconds
        return int(float(ttl))


# ======================================================================

# Phase 5: GuardedCrew Wrapper
# ======================================================================



class GuardedCrewBuilder:
    """Builder for GuardedCrew with policy-based warrant issuance."""

    def __init__(
        self,
        agents: List[Any],
        tasks: List[Any],
        process: Any = None,
    ):
        """Initialize with CrewAI Crew components.

        Args:
            agents: List of CrewAI Agent instances
            tasks: List of CrewAI Task instances
            process: CrewAI Process (sequential, hierarchical, etc.)
        """
        self._agents = agents
        self._tasks = tasks
        self._process = process
        self._issuer_warrant: Optional[Warrant] = None
        self._issuer_chain: Optional[List[Warrant]] = None
        self._issuer_key: Optional[SigningKey] = None
        self._trusted_roots: Optional[list] = None
        self._policy: Dict[str, List[str]] = {}
        self._constraints: Dict[str, Dict[str, Dict[str, Constraint]]] = {}
        self._on_denial: DenialMode = "raise"
        self._audit_callback: Optional[Callable[[AuditEvent], None]] = None
        self._strict: bool = False
        self._ttl: Optional[str] = None

    def with_issuer(
        self,
        warrant: Warrant,
        signing_key: SigningKey,
        *,
        warrant_chain: Optional[List[Warrant]] = None,
    ) -> "GuardedCrewBuilder":
        """Set the warrant issuer for Tier 2.

        The issuer will create per-agent warrants based on the policy. Each
        agent warrant carries the issuer warrant (and its parents) as its
        chain, so it verifies against the trusted root alone. If the issuer
        warrant was itself delegated, pass its parents as ``warrant_chain``,
        or pass the whole chain as ``warrant`` (WarrantStack string or
        root-first list). Without explicit parents, call-time ``chain_scope()``
        supplies ancestry; directly trusting the issuer key still works when
        no ambient chain is present.
        """
        self._issuer_warrant, self._issuer_chain = split_presented_warrant(warrant, warrant_chain)
        self._issuer_key = signing_key
        return self

    def with_trusted_roots(self, roots: list) -> "GuardedCrewBuilder":
        """Set trusted root public keys for every agent guard."""
        self._trusted_roots = list(roots)
        return self

    def policy(self, agent_tools: Dict[str, List[str]]) -> "GuardedCrewBuilder":
        """Set which tools each agent is allowed to use.

        Args:
            agent_tools: Dict mapping agent role -> list of allowed tools

        Example:
            .policy({
                "researcher": ["web_search", "read_file"],
                "writer": ["write_file"],
            })
        """
        self._policy = agent_tools
        return self

    def constraints(self, agent_constraints: Dict[str, Dict[str, Dict[str, Constraint]]]) -> "GuardedCrewBuilder":
        """Set per-tool constraints for each agent.

        Args:
            agent_constraints: Dict[agent_role, Dict[tool_name, Dict[arg, constraint]]]

        Example:
            .constraints({
                "researcher": {
                    "web_search": {"query": Pattern("arxiv:*")},
                },
            })
        """
        self._constraints = agent_constraints
        return self

    def on_denial(self, mode: DenialMode) -> "GuardedCrewBuilder":
        """Set denial handling mode."""
        self._on_denial = mode
        return self

    def audit(self, callback: Callable[[AuditEvent], None]) -> "GuardedCrewBuilder":
        """Set audit callback for all agent guards."""
        self._audit_callback = callback
        return self

    def strict(self, enabled: bool = True) -> "GuardedCrewBuilder":
        """Enable strict mode.

        Strict mode raises :class:`UnguardedToolError` for tool calls reported
        with :func:`report_unguarded_call`. CrewAI does not report tool calls
        that bypass its hooks, so nothing is detected automatically; a
        warning says so when strict mode is enabled.
        """
        if enabled:
            _warn_strict_mode_detects_nothing()
        self._strict = enabled
        return self

    def ttl(self, ttl: str) -> "GuardedCrewBuilder":
        """Set TTL for generated warrants."""
        self._ttl = ttl
        return self

    def build(self) -> "_GuardedCrewImpl":
        """Build the GuardedCrew instance."""
        return _GuardedCrewImpl(
            agents=self._agents,
            tasks=self._tasks,
            process=self._process,
            issuer_warrant=self._issuer_warrant,
            issuer_key=self._issuer_key,
            policy=self._policy,
            constraints=self._constraints,
            on_denial=self._on_denial,
            audit_callback=self._audit_callback,
            strict=self._strict,
            ttl=self._ttl,
            issuer_chain=self._issuer_chain,
            trusted_roots=self._trusted_roots,
        )


class _GuardedCrewImpl:
    """Crew wrapper with policy-based per-agent authorization.

    Automatically issues warrants and protects tools for each agent
    based on the defined policy.

    Note: Use GuardedCrew() factory function, not this class directly.
    """

    def __init__(
        self,
        agents: List[Any],
        tasks: List[Any],
        process: Any,
        issuer_warrant: Optional[Warrant],
        issuer_key: Optional[SigningKey],
        policy: Dict[str, List[str]],
        constraints: Dict[str, Dict[str, Dict[str, Constraint]]],
        on_denial: str,
        audit_callback: Optional[Callable[[AuditEvent], None]],
        strict: bool,
        ttl: Optional[str],
        issuer_chain: Optional[List[Warrant]] = None,
        trusted_roots: Optional[list] = None,
    ):
        self._agents = agents
        self._tasks = tasks
        self._process = process
        self._issuer_warrant = issuer_warrant
        self._issuer_key = issuer_key
        self._policy = policy
        self._constraints = constraints
        self._on_denial = on_denial
        self._audit_callback = audit_callback
        self._strict = strict
        self._ttl = ttl
        self._issuer_chain = issuer_chain
        self._trusted_roots = trusted_roots

        # Built crew instance (created on first kickoff)
        self._crew = None

        # Per-agent guards
        self._guards: Dict[str, CrewAIGuard] = {}

    def _get_agent_role(self, agent: Any) -> str:
        """Extract role from CrewAI agent."""
        if hasattr(agent, "role"):
            return agent.role
        return str(agent)

    def _build_agent_guard(self, agent: Any) -> CrewAIGuard:
        """Build a guard for a specific agent based on policy."""
        role = self._get_agent_role(agent)
        allowed_tools = self._policy.get(role, [])
        agent_constraints = self._constraints.get(role, {})

        builder = GuardBuilder()

        for tool_name in allowed_tools:
            tool_constraints = agent_constraints.get(tool_name, {})
            if tool_constraints:
                builder.allow(tool_name, **tool_constraints)
            else:
                # Allow tool with no parameter constraints (for zero-arg tools)
                # Note: With closed-world semantics, any arguments will be rejected
                builder.allow(tool_name, **{})

        builder.on_denial(self._on_denial)

        if self._audit_callback:
            builder.audit(self._audit_callback)

        if self._trusted_roots is not None:
            builder.with_trusted_roots(self._trusted_roots)

        # Tier 2: Issue per-agent warrant from issuer
        if self._issuer_warrant and self._issuer_key:
            # Generate agent-specific signing key (in production, agent provides their own)
            agent_key = SigningKey.generate()

            # Delegate warrant to this agent with narrowed scope
            delegator = WarrantDelegator()
            try:
                agent_warrant = delegator.delegate(
                    parent_warrant=self._issuer_warrant,
                    parent_key=self._issuer_key,
                    child_holder=agent_key.public_key,
                    attenuations={tool: agent_constraints.get(tool, {}) for tool in allowed_tools},
                    ttl=_parse_ttl(self._ttl) if self._ttl else None,
                )
                # The issuer warrant (and its parents) travel with the agent
                # warrant so it verifies against the trusted root alone.
                builder.with_warrant(
                    agent_warrant,
                    agent_key,
                    warrant_chain=(
                        [*self._issuer_chain, self._issuer_warrant]
                        if self._issuer_chain is not None else None
                    ),
                )
                logger.debug(f"Issued Tier 2 warrant to agent '{role}'")
            except EscalationAttempt:
                # Escalation attempt during delegation is always a security error
                raise
            except Exception as e:
                # SECURITY: Fail-closed - if issuer is configured but delegation fails,
                # don't proceed with unguarded agent
                raise CrewAIConfigurationError(
                    f"Failed to issue warrant to agent '{role}': {e}. "
                    "Warrant issuance is required when .with_issuer() is configured. "
                    "Check that the issuer warrant has the necessary capabilities."
                )

        guard = builder.build()
        guard._crew_issuer = self._issuer_warrant
        return guard

    def _protect_agents(self) -> List[Any]:
        """Build guards for all agents (tools are protected via hooks)."""
        for agent in self._agents:
            role = self._get_agent_role(agent)

            if _is_agent_adapter(agent):
                raise CrewAIConfigurationError(
                    f"Agent '{role}' is a CrewAI agent adapter ({type(agent).__name__}). "
                    "Adapter agents run tools through another framework and do not "
                    "call before_tool_call hooks, so this guard cannot check them. "
                    "Use a native crewai.Agent, or guard the tools with that "
                    "framework's Tenuo integration."
                )

            if role not in self._policy:
                # SECURITY: Fail-closed - agents not in policy cannot execute
                raise CrewAIConfigurationError(
                    f"Agent '{role}' is not listed in policy. "
                    "All agents must be covered by the policy for security. "
                    f"Add '{role}' to .policy() configuration."
                )

            guard = self._build_agent_guard(agent)
            self._guards[role] = guard

        for task in self._tasks:
            assigned = getattr(task, "agent", None)
            if _is_agent_adapter(assigned):
                raise CrewAIConfigurationError(
                    "A task uses an agent adapter, whose tools bypass before_tool_call hooks. "
                    "Use a native crewai.Agent covered by this crew's policy."
                )
            if assigned is not None and not any(assigned is agent for agent in self._agents):
                raise CrewAIConfigurationError(
                    "A task's agent is absent from the guarded agents list. "
                    "Add that agent to agents and policy before running the crew."
                )

        # Return agents unmodified - hooks will intercept tool calls
        return list(self._agents)

    def _create_combined_hook(self) -> Callable[[Any], Optional[bool]]:
        """Create a hook that routes to the appropriate per-agent guard."""
        from copy import copy
        from .config import _config_context, get_config
        from .consumption import _set_current_idempotency_key
        from .decorators import _chain_context, chain_scope
        from .runtime import _runtime_context, get_runtime

        guards = {role: copy(guard) for role, guard in self._guards.items()}
        # Carry policy into CrewAI workers, not per-call outputs such as the
        # idempotency key shared by hooks and the downstream tool handler.
        config = get_config()
        kickoff_runtime = get_runtime()
        roots = resolve_trusted_roots(None)
        if roots is None and kickoff_runtime is not None:
            roots = list(kickoff_runtime.trusted_roots)
        kickoff_config = replace(config, trusted_roots=list(roots or []), _authorizer=None)
        kickoff_chain = list(chain_scope() or [])
        for guard in guards.values():
            guard._allowed = {tool: dict(constraints) for tool, constraints in guard._allowed.items()}
            guard._namespaced = guard._index_namespaced(guard._allowed)
            guard_roots = resolve_trusted_roots(guard._trusted_roots)
            if guard_roots is None:
                guard_roots = roots
            # An empty explicit list also freezes the absence of trust: a
            # later Runtime.install() must not grant this kickoff authority.
            guard._trusted_roots = list(guard_roots or [])

        def guarded_crew_hook(context: Any) -> Optional[bool]:
            """Combined hook for GuardedCrew - routes to per-agent guards."""
            # Extract agent role from context
            agent = getattr(context, "agent", None)
            role = None
            if agent:
                if hasattr(agent, "role"):
                    role = agent.role
                elif hasattr(agent, "name"):
                    role = agent.name

            if role is None:
                # SECURITY: Fail-closed - cannot determine agent, block
                logger.warning("GuardedCrew hook: cannot determine agent role, blocking")
                _set_current_idempotency_key(None)
                return False

            guard = guards.get(role)
            if guard is None:
                # SECURITY: Fail-closed - agent not in policy
                logger.warning(f"GuardedCrew hook: no guard for role '{role}', blocking")
                _set_current_idempotency_key(None)
                return False

            config_token = _config_context.set(kickoff_config)
            chain_token = _chain_context.set(kickoff_chain)
            runtime_token = _runtime_context.set(kickoff_runtime)
            try:
                result = guard.authorize_hook(context, agent_role=role)
                if result is False:
                    _set_current_idempotency_key(None)
                return result
            except Exception:
                _set_current_idempotency_key(None)
                logger.exception("GuardedCrew hook failed; blocking tool call")
                return False
            finally:
                _runtime_context.reset(runtime_token)
                _chain_context.reset(chain_token)
                _config_context.reset(config_token)

        return guarded_crew_hook

    def kickoff(self, inputs: Optional[Dict[str, Any]] = None) -> Any:
        """Execute the crew with authorization enforcement.

        This is the main entry point that mirrors CrewAI's Crew.kickoff().
        """
        try:
            from crewai import Crew  # type: ignore[import-not-found,import-untyped]
        except ImportError:
            raise ImportError("crewai is required for GuardedCrew. Install with: pip install crewai")

        if not HOOKS_AVAILABLE:
            raise ImportError(
                "CrewAI hooks API not available. "
                "GuardedCrew requires crewai>=1.5. "
                "Install with: pip install 'crewai>=1.5'"
            )

        # Build guards for all agents
        agents = self._protect_agents()

        # Build the crew
        crew_kwargs = {
            "agents": agents,
            "tasks": self._tasks,
        }
        if self._process is not None:
            crew_kwargs["process"] = self._process

        self._crew = Crew(**crew_kwargs)  # type: ignore[assignment,arg-type]

        # Register combined hook for all agents
        combined_hook = self._create_combined_hook()
        register_before_tool_call_hook(combined_hook)  # type: ignore[arg-type]

        try:
            # Execute in guarded zone if strict mode
            if self._strict:
                # Use first available guard for context (all agents use same strict setting)
                first_guard = list(self._guards.values())[0] if self._guards else None
                with _guarded_zone(first_guard, strict=True):  # type: ignore[arg-type]
                    result = self._crew.kickoff(inputs=inputs)  # type: ignore[attr-defined]

                    # Check for strict mode violations
                    unguarded = get_unguarded_calls()
                    if unguarded:
                        # Deduplicate and sort for cleaner error
                        unique_unguarded = sorted(set(unguarded))
                        raise UnguardedToolError(unique_unguarded, "GuardedCrew.kickoff")

                    return result
            else:
                return self._crew.kickoff(inputs=inputs)  # type: ignore[attr-defined]
        finally:
            # Always unregister the hook
            unregister_before_tool_call_hook(combined_hook)  # type: ignore[arg-type]

    @property
    def guards(self) -> Dict[str, CrewAIGuard]:
        """Get per-agent guards for introspection."""
        return self._guards


# Convenience factory function
def GuardedCrew(
    agents: List[Any],
    tasks: List[Any],
    process: Any = None,
) -> GuardedCrewBuilder:
    """Create a GuardedCrew builder.

    Example:
        crew = (GuardedCrew(
            agents=[researcher, writer],
            tasks=[...],
            process=Process.sequential)
            .policy({
                "researcher": ["web_search"],
                "writer": ["write_file"],
            })
            .strict()
            .build())
    """
    return GuardedCrewBuilder(agents, tasks, process)


# ======================================================================

# Re-exports for convenience
# ======================================================================


__all__ = [
    # Builder
    "GuardBuilder",
    "CrewAIGuard",
    # Hooks support
    "HOOKS_AVAILABLE",
    # Delegation (Phase 4)
    "WarrantDelegator",
    # Crew/Flow (Phase 5)
    "guarded_step",
    "GuardedCrew",
    "GuardedCrewBuilder",
    "get_active_guard",
    "is_strict_mode",
    # Exceptions
    "TenuoCrewAIError",
    "ToolDenied",
    "CrewAIConstraintViolation",
    "UnlistedArgument",
    "MissingSigningKey",
    "CrewAIConfigurationError",
    "EscalationAttempt",
    "UnguardedToolError",
    # Tier 2 exceptions (Phase 3)
    "WarrantExpired",
    "InvalidPoP",
    "UntrustedWarrant",
    "WarrantToolDenied",
    # Result types
    "DenialResult",
    "AuditEvent",
    "ExplanationResult",
    # Constraints (re-export for convenience)
    "Pattern",
    "Exact",
    "OneOf",
    "Range",
    "Regex",
    "Cidr",
    "UrlPattern",
    "Contains",
    "Subset",
    "Wildcard",
    "AnyOf",
    "All",
    "Not",
    "NotOneOf",
    "CEL",
    "Subpath",
    "UrlSafe",
    "Shlex",
    # Type
    "Constraint",
    "DenialMode",
    # Utility
    "enable_debug",
]
