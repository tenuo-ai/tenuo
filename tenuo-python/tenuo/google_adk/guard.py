"""
Tenuo Google ADK Integration - Warrant-Based Authorization

Provides constraint enforcement for Google ADK agents with two tiers:

**Tier 1 (Guardrails)**: Runtime constraint checking without cryptography.
    Rejects out-of-policy tool calls in trusted application code. Uses `allows()` for logic checks.

**Tier 2 (Warrant + PoP)**: Cryptographic authorization with Proof-of-Possession.
    Uses warrant.authorize() which verifies signature, skill grant, AND constraints.

    Note: In ADK (same-process), PoP proves the agent holds the signing key that
    matches the warrant holder. For true distributed PoP where signature is
    generated remotely, use the A2A module instead.

Security Philosophy (Fail Closed):
    Tenuo follows a "fail closed" security model. When in doubt, deny:
    - Unknown constraint types are rejected (not silently passed)
    - Unknown arguments are rejected (zero-trust)
    - Missing constraint attributes cause denial
    - Warrant without signing_key raises MissingSigningKeyError

Usage (Builder Pattern - Recommended):
    from tenuo.google_adk import GuardBuilder
    from tenuo import SigningKey

    guard = (GuardBuilder()
        .with_warrant(my_warrant, agent_key)
        .map_skill("read_file_tool", "read_file", path="file_path")
        .map_skill("search_tool", "search")
        .on_denial("raise")
        .build())

    agent = Agent(
        tools=guard.filter_tools([read_file, search, shell]),
        before_tool_callback=guard.before_tool,
    )

Usage (Direct Constructor):
    from tenuo.google_adk import TenuoGuard
    from tenuo import SigningKey

    guard = TenuoGuard(
        warrant=my_warrant,
        signing_key=agent_key,
        skill_map={"read_file_tool": "read_file"},
    )

    agent = Agent(
        tools=guard.filter_tools([read_file, search, shell]),
        before_tool_callback=guard.before_tool,
    )

Usage (Dry Run - Development):
    guard = TenuoGuard(
        warrant=my_warrant,
        signing_key=agent_key,
        dry_run=True,  # Log denials but don't block
    )
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Union

from tenuo._enforcement import (
    EnforcementResult,
    _log_observed_denial,
    _resolve_presented_parents,
    enforce_tool_call,
    enforce_tool_call_async,
    split_presented_warrant,
)
from tenuo.approval import (
    ApprovalDenied,
    ApprovalRequired,
    ApprovalVerificationError,
)
from tenuo.config import resolve_trusted_roots, should_block_violation
from tenuo.exceptions import ApprovalExpired, ConfigurationError, InsufficientApprovals, InvalidApproval

if TYPE_CHECKING:
    from google.adk.tools.base_tool import BaseTool  # type: ignore[import-not-found,import-untyped]
    from google.adk.tools.tool_context import ToolContext  # type: ignore[import-not-found,import-untyped]
    from tenuo_core import SigningKey, Warrant

logger = logging.getLogger(__name__)


class ToolAuthorizationError(Exception):
    """Raised when tool authorization fails and on_denial='raise'."""

    def __init__(self, message: str, tool_name: str, tool_args: Dict[str, Any]):
        super().__init__(message)
        self.tool_name = tool_name
        self.tool_args = tool_args


class MissingSigningKeyError(Exception):
    """Raised when PoP is required but no signing key is available."""

    def __init__(self):
        super().__init__(
            "Warrant provided without signing_key. For Tier 2 (PoP) authorization, "
            "pass signing_key= to TenuoGuard. For Tier 1 (guardrails only), use "
            "require_pop=False."
        )


def _approval_denial_reason(error: BaseException) -> str:
    """Denial text for an approval failure raised by the shared path."""
    if isinstance(error, ApprovalDenied):
        return "Approval denied"
    if isinstance(error, ApprovalRequired):
        return "Approval required: no approval handler or approvals were provided"
    return "Approval failed verification"


class TenuoGuard:
    """
    Tenuo integration for Google ADK.

    Provides warrant-based authorization and constraint enforcement for ADK agents.

    Supports two authorization tiers:
        - Tier 1 (Guardrails): Logic-only checks without cryptography
        - Tier 2 (PoP): Full cryptographic Proof-of-Possession verification

    Security: By default, requires signing_key for PoP. Set require_pop=False
    for Tier 1 local policy checks. That mode does not verify issuer authority,
    holder proof, or a delegation chain, even when a warrant supplies the constraints.
    """

    def __init__(
        self,
        warrant: Optional["Warrant"] = None,
        signing_key: Optional["SigningKey"] = None,
        trusted_roots: Optional[list] = None,
        warrant_key: Optional[str] = "__tenuo_warrant__",
        skill_map: Optional[Dict[str, str]] = None,
        arg_map: Optional[Dict[str, Dict[str, str]]] = None,
        constraints: Optional[Dict[str, Dict[str, Any]]] = None,  # Direct constraints
        allow_tools: Optional[List[str]] = None,  # Allowlist for Tier 1 (explicit grants)
        denial_detail: str = "full",  # "full", "minimal", "silent"
        audit_log: Union[None, str, Any] = None,
        on_denial: str = "return",  # "return" or "raise"
        on_deny: Optional[str] = None,  # Deprecated: use on_denial
        require_pop: bool = True,  # Default to secure mode
        dry_run: bool = False,  # Log denials but don't block
        include_hints: bool = True,  # Include recovery hints in denials
        redact_args_in_logs: bool = True,
        approval_handler: Optional[Any] = None,
        approvals: Optional[list] = None,
        control_plane: Optional[Any] = None,
        *,
        warrant_chain: Optional[List["Warrant"]] = None,
        warrant_resolver: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        """
        Initialize TenuoGuard.

        Args:
            warrant: Static warrant to use for all tool calls. May also be the
                whole delegation chain as one token: an encoded WarrantStack
                string or a root-first list of warrants (the last is the leaf).
            signing_key: Signing key for Proof-of-Possession (required for Tier 2)
            trusted_roots: List of trusted issuer public keys (tenuo_core.PublicKey).
                Warrant issuers are verified against these roots via
                Authorizer.authorize_one() — closes the self-signed trust gap.
                Always supply in production. Emits SecurityWarning when omitted.
            warrant_key: Key to look up warrant in ToolContext.state (for dynamic warrants).
                The state value may be a Warrant, a base64 warrant or WarrantStack
                string, or a root-first list of warrants. Session state can be
                written by tools and by whoever starts the run, so any of them
                can replace the warrant; prefer ``warrant_resolver``.
            warrant_resolver: Callable ``(tool_context) -> warrant`` returning the
                warrant for this call from a source the model cannot write,
                for example a server-side store keyed by ``tool_context.user_id``.
                Accepts the same forms as ``warrant_key`` values, or ``None``
                for no warrant, which denies the call even with local allow
                rules. Cannot be combined with a static warrant. When set,
                session state is not consulted.
            skill_map: Map ADK tool names to warrant skill names
            arg_map: Map tool argument names to constraint parameter names
            constraints: Direct constraints for Tier 1 mode (no warrant)
                        e.g., {"read_file": {"path": Subpath("/data")}}
            allow_tools: Allowlist of tools (Tier 1 mode) - explicit grants only
            denial_detail: Detail level for denial messages ("full", "minimal", "silent")
            audit_log: File path or file-like object for audit logging
            on_denial: How to handle denied calls — "return" (return an error dict,
                default) or "raise" (raise ToolAuthorizationError).
            on_deny: Deprecated alias for on_denial. Use on_denial instead.
            require_pop: If True (default), requires signing_key for Tier 2 authorization.
                        Set to False for Tier 1 local policy checks. Issuer, holder,
                        and delegation signatures are not verified in that mode.
            dry_run: If True, log denials but don't block. Useful for testing.
            include_hints: If True (default), include recovery hints in denial messages.
            control_plane: Optional :class:`tenuo.control_plane.ControlPlaneClient` instance.
                           When provided, every allow and deny decision is emitted
                           for audit and observability.
            warrant_chain: Parent warrants of a delegated warrant, root-first and
                excluding the leaf, so the chain verifies back to a trusted root
                without ``chain_scope``. Also used as the default parents for a
                session-state warrant that does not carry its own stack. The
                chain is only verified on the Tier 2 path (``require_pop=True``,
                the default). With ``require_pop=False`` the guard stays Tier 1:
                it checks the leaf's grants and constraints locally and does not
                cryptographically verify the chain, the leaf, or its root.

        Raises:
            ConfigurationError: If static and resolver warrants are combined,
                the resolver is not callable, ``warrant`` is a multi-warrant stack and
                ``warrant_chain`` is also given, or a token does not decode.
        """
        if warrant_resolver is not None:
            if not callable(warrant_resolver):
                raise ConfigurationError("warrant_resolver must be callable")
            if warrant is not None:
                raise ConfigurationError("Pass either a static warrant or warrant_resolver, not both")
        if on_deny is not None:
            import warnings
            warnings.warn(
                "TenuoGuard: 'on_deny' is deprecated, use 'on_denial' instead.",
                DeprecationWarning,
                stacklevel=2,
            )
            on_denial = on_deny
        self._warrant, self._warrant_chain = split_presented_warrant(warrant, warrant_chain)
        self._signing_key = signing_key
        self._trusted_roots = trusted_roots
        self._warrant_key = warrant_key
        self._warrant_resolver = warrant_resolver
        self._warned_state_warrant = False
        self._skill_map = skill_map or {}
        self._arg_map = arg_map or {}
        self._constraints = constraints or {}  # Direct constraints for Tier 1
        self._allow_tools = allow_tools or []  # Allowlist (explicit grants)
        self._denial_detail = denial_detail
        self._on_denial = on_denial
        self._require_pop = require_pop
        self._dry_run = dry_run
        self._include_hints = include_hints
        self._redact_args_in_logs = redact_args_in_logs
        self._approval_handler = approval_handler
        self._approvals = approvals
        if control_plane is None:
            from ..control_plane import get_or_create
            control_plane = get_or_create()
        self._control_plane = control_plane

        # Handle audit log: string path or file-like object
        self._owns_audit_log = False
        self._audit_log: Any = None
        if isinstance(audit_log, str):
            try:
                self._audit_log = open(audit_log, "a")  # noqa: SIM115
                self._owns_audit_log = True
            except Exception:
                logger.error("Failed to open audit log file %r", audit_log, exc_info=True)
                raise
        else:
            self._audit_log = audit_log

    # -------------------------------------------------------------------------
    # Tool Filtering
    # -------------------------------------------------------------------------

    def filter_tools(
        self,
        tools: List[Callable],
        warrant: Optional["Warrant"] = None,
    ) -> List[Callable]:
        """
        Filter tools to only those granted in the warrant or allowlist.

        Args:
            tools: List of tool functions/objects to filter
            warrant: Optional warrant to use (defaults to self._warrant)
                     Pass explicitly for dynamic/per-request warrants.

        Returns:
            List of tools that are granted

        Note:
            - For dynamic warrants (warrant_key), pass warrant explicitly
            - For direct constraints (Tier 1), uses the allowlist/constraints
            - Only explicitly granted tools are returned (Tenuo philosophy)
        """
        effective_warrant = split_presented_warrant(warrant)[0] if warrant is not None else self._warrant

        # Build set of allowed skills
        if effective_warrant is not None:
            granted = self._get_granted_skills(effective_warrant)
        elif self._constraints or self._allow_tools:
            # Direct constraints mode: use allowlist + constraint keys
            granted = set(self._allow_tools) | set(self._constraints.keys())
        else:
            return []  # No warrant and no allowlist = no tools

        result = []
        for tool in tools:
            # ADK tools usually have a name attribute, or use __name__ for functions
            tool_name = getattr(tool, "name", getattr(tool, "__name__", str(tool)))
            skill_name = self._skill_map.get(tool_name, tool_name)

            # Only include explicitly granted tools
            if skill_name in granted:
                result.append(tool)

        return result

    def _get_granted_skills(self, warrant: Any) -> set[str]:
        """Extract set of granted skill names from warrant capabilities or tools."""
        # Warrants created with .capability("x", ...) store grants in capabilities.
        caps = getattr(warrant, "capabilities", {})
        if caps:
            return set(caps.keys())
        # Warrants created with .tools(["x"]) store grants as a flat tools list
        # (no per-tool constraints).  Fall back to that list so Tier 1 doesn't
        # incorrectly deny all tools for this warrant style.
        tools = getattr(warrant, "tools", None)
        if tools:
            return set(tools)
        return set()

    # -------------------------------------------------------------------------
    # Constraint Checking (Tier 1 Only)
    # -------------------------------------------------------------------------
    #
    # NOTE: This is used ONLY for Tier 1 (guardrails-only) mode.
    # Tier 2 uses warrant.authorize() which does ALL checks in Rust core.
    #
    # UNIFIED INTERFACE: All Rust core constraints now support satisfies(value):
    #   - constraint.satisfies(value) -> Rust core (handles type conversion)
    #
    # The satisfies() method is the preferred interface. It:
    #   - Accepts any Python value and converts to appropriate Rust type
    #   - Calls the constraint's native matches() logic in Rust
    #   - Returns True/False consistently
    #
    # WILDCARD SECURITY:
    #   - Runtime check always returns True (matches everything)
    #   - ATTENUATION check in Rust prevents escalation TO Wildcard
    #   - You can narrow FROM Wildcard to any constraint
    #   - You CANNOT expand any constraint TO Wildcard (WildcardExpansion error)
    #
    # For security-critical deployments, use Tier 2 (PoP) which ensures
    # ALL constraint checking happens in the cryptographically-verified
    # Rust core via warrant.authorize().

    def _check_constraint(self, constraint: Any, value: Any) -> bool:
        """
        Check if value satisfies constraint (Tier 1 only).

        SECURITY: Fails closed (returns False) for unknown constraint types.

        NOTE: For Tier 2, use warrant.authorize() instead — it does
        ALL constraint checking in the Rust core with PoP verification.
        """
        try:
            # Range requires numeric coercion before satisfies()
            if type(constraint).__name__ == "Range" and hasattr(constraint, "satisfies"):
                try:
                    return constraint.satisfies(float(value))
                except (ValueError, TypeError):
                    return False  # Non-numeric value fails Range check

            # Unified interface: all Rust-core constraints implement satisfies()
            if hasattr(constraint, "satisfies"):
                return constraint.satisfies(value)

            # Unknown constraint type — fail closed
            logger.warning(
                f"Unknown constraint type '{type(constraint).__name__}' - failing closed"
            )
            return False

        except Exception as e:
            logger.warning(f"Constraint check failed with exception: {e} - failing closed")
            return False

    def _get_skill_constraints(self, warrant: Any, skill_name: str) -> Dict[str, Any]:
        """Get constraints for a skill from warrant."""
        # Check capabilities first (new format)
        caps = getattr(warrant, "capabilities", {})
        if caps and skill_name in caps:
            return caps[skill_name]

        # Check grants (intermediate format)
        grants = getattr(warrant, "grants", [])
        for grant in grants:
            if isinstance(grant, dict) and grant.get("skill") == skill_name:
                return grant.get("constraints", {})

        return {}

    # -------------------------------------------------------------------------
    # Callbacks (Layer 1.5)
    # -------------------------------------------------------------------------

    def before_tool(
        self,
        tool: "BaseTool",
        args: Dict[str, Any],
        tool_context: "ToolContext",
    ) -> Optional[Dict[str, Any]]:
        """
        ADK before_tool_callback implementation.

        Returns:
            None: Allow tool execution
            Dict: Skip tool, use this as result (denial message)
        """
        import time
        start_ns = time.perf_counter_ns()

        # Map tool name to skill
        skill_name = self._skill_map.get(tool.name, tool.name)

        # Remap arguments based on arg_map
        validation_args = self._remap_args(skill_name, args)

        # =======================================================================
        # MODE DETECTION: Warrant vs Direct Constraints
        # =======================================================================
        try:
            warrant, warrant_chain = self._get_warrant_and_chain(tool_context)
        except ConfigurationError as e:
            return self._deny(f"Invalid warrant: {e}", tool.name, args, start_ns=start_ns)
        use_direct_constraints = warrant is None and (self._constraints or self._allow_tools)

        if warrant is None and not use_direct_constraints:
            return self._deny("No warrant or constraints available", tool.name, args,
                              start_ns=start_ns)

        # =======================================================================
        # Tier 2: Warrant + PoP Authorization (Cryptographic)
        # =======================================================================
        if warrant is not None and self._require_pop:
            if self._signing_key is None:
                raise MissingSigningKeyError()

            try:
                # Bind warrant to create BoundWarrant for enforce_tool_call
                bound_warrant = warrant.bind(self._signing_key)

                # Use shared enforcement logic for PoP authorization
                # This verifies: signature, skill grant, expiry, AND constraint satisfaction
                try:
                    result = enforce_tool_call(
                        tool_name=skill_name,
                        tool_args=validation_args,
                        bound_warrant=bound_warrant,
                        trusted_roots=resolve_trusted_roots(self._trusted_roots),
                        approval_handler=self._approval_handler,
                        approvals=self._approvals,
                        warrant_chain=warrant_chain,
                        defaults=self._tool_defaults(tool, skill_name, args),
                    )
                except (
                    ApprovalDenied,
                    ApprovalExpired,
                    ApprovalRequired,
                    ApprovalVerificationError,
                    InvalidApproval,
                ) as e:
                    # The shared path raises approval failures instead of
                    # returning a denial. Deny the call the same way as any
                    # other, instead of letting the exception end the run.
                    reason = _approval_denial_reason(e)
                    cp_emitted = self._collect_approval_denial_receipt(
                        e, reason, skill_name, validation_args, bound_warrant, warrant_chain, start_ns
                    )
                    return self._deny(
                        reason, tool.name, args, start_ns=start_ns, _cp_already_emitted=cp_emitted
                    )

                if self._control_plane is not None:
                    latency_us = (time.perf_counter_ns() - start_ns) // 1000
                    _warrant_stack = None
                    try:
                        from tenuo_core import encode_warrant_stack
                        _warrant_stack = encode_warrant_stack([*(warrant_chain or []), bound_warrant.warrant])
                    except Exception:
                        logger.warning(
                            "encode_warrant_stack failed; warrant stack will be missing "
                            "from control plane event for '%s'",
                            skill_name,
                            exc_info=True,
                        )
                    try:
                        self._control_plane.emit_for_enforcement(
                            result, chain_result=result.chain_result,
                            latency_us=latency_us,
                            warrant_stack_override=_warrant_stack,
                        )
                    except Exception:
                        logger.warning(
                            "Control plane emission failed for '%s'; audit event lost",
                            skill_name,
                            exc_info=True,
                        )

                if not result.allowed:
                    # Map error types to appropriate denial messages
                    if result.error_type == "expired":
                        return self._deny("Warrant expired", tool.name, args,
                                          start_ns=start_ns, _cp_already_emitted=True)
                    if result.error_type == "insufficient_approvals":
                        return self._deny_insufficient_approvals(
                            result, tool.name, args,
                            start_ns=start_ns, _cp_already_emitted=True,
                        )
                    # Get detailed reason for other denial types
                    reason, constraint_param, constraint = self._denial_info_for(
                        result, warrant, skill_name, validation_args
                    )
                    return self._deny(
                        f"Authorization failed: {reason}",
                        tool.name,
                        args,
                        constraint_param=constraint_param,
                        constraint=constraint,
                        start_ns=start_ns,
                        _cp_already_emitted=True,
                    )

                # PoP authorized - tool call is allowed (or observed: the shared
                # observe mode let a denial through, so audit it as one)
                self._audit_tier2_allow(result, tool.name, args, warrant)
                return None

            except AttributeError as e:
                # Warrant doesn't have bind() method
                logger.warning(f"Warrant missing required methods: {e}")
                return self._deny(
                    f"Warrant type doesn't support PoP: {type(warrant).__name__}",
                    tool.name,
                    args,
                )

        return self._before_tool_tier1(tool, args, warrant, skill_name, validation_args, start_ns=start_ns)

    def _before_tool_tier1(
        self,
        tool: "BaseTool",
        args: Dict[str, Any],
        warrant: Optional["Warrant"],
        skill_name: str,
        validation_args: Dict[str, Any],
        *,
        start_ns: int,
    ) -> Optional[Dict[str, Any]]:
        """Apply local policy to the warrant already resolved for this call."""
        import time

        use_direct_constraints = warrant is None and (self._constraints or self._allow_tools)
        # =======================================================================
        # Tier 1: Guardrails-Only Authorization (Logic Checks)
        # =======================================================================
        # Tier 1: local policy checks. A warrant on this path supplies constraints.
        # Issuer, holder, and delegation signatures are checked on the require_pop path.

        # Determine constraints source
        if use_direct_constraints:
            # Direct constraints from builder (no warrant)
            if skill_name not in self._constraints and skill_name not in self._allow_tools:
                return self._deny(f"Tool '{tool.name}' not in allowlist", tool.name, args,
                                  start_ns=start_ns)
            constraints = self._constraints.get(skill_name, {})
        else:
            # Warrant-based Tier 1
            # Check expiry
            is_expired = self._check_expiry(warrant)
            if is_expired:
                return self._deny("Warrant expired", tool.name, args, start_ns=start_ns)

            # Check skill is granted
            if not self._skill_granted(warrant, skill_name):
                return self._deny(f"Tool '{tool.name}' not authorized", tool.name, args,
                                  start_ns=start_ns)

            # Get constraints for this skill
            constraints = self._get_skill_constraints(warrant, skill_name)

        # =======================================================================
        # ZERO TRUST: Check ALL arguments against constraints
        # =======================================================================
        # Same rules as the Rust core's ConstraintSet when the skill has any
        # constraints (no constraints means any arguments, as in the core):
        # - Every argument needs its own constraint. Wildcard() covers only
        #   its own argument; "_allow_unknown" is the only opt-out.
        # - Every constrained argument must be present: ADK passes only the
        #   arguments the model sent, so an omitted one would run with the
        #   tool's default unchecked.
        # - Argument names are not special: a "_"-prefixed argument is a real
        #   tool argument and is checked like any other.
        if constraints:
            allows_unknown = constraints.get("_allow_unknown", False) is True
            checked = {k: c for k, c in constraints.items() if k != "_allow_unknown"}

            for arg_name in validation_args:
                if arg_name not in checked and not allows_unknown:
                    return self._deny(
                        f"Unknown argument '{arg_name}' - not in constraints",
                        tool.name,
                        args,
                        start_ns=start_ns,
                    )

            for arg_name, constraint in checked.items():
                if arg_name not in validation_args:
                    return self._deny(
                        f"Missing required argument '{arg_name}'",
                        tool.name,
                        args,
                        constraint_param=arg_name,
                        constraint=constraint,
                        start_ns=start_ns,
                    )
                try:
                    satisfied = self._check_constraint(constraint, validation_args[arg_name])
                except Exception as e:
                    logger.warning(f"Constraint implementation bug causing denial for '{arg_name}': {e}")
                    return self._deny(
                        f"Argument '{arg_name}' violates constraint (internal validation error)",
                        tool.name,
                        args,
                        start_ns=start_ns,
                    )
                if not satisfied:
                    return self._deny(
                        f"Argument '{arg_name}' violates constraint",
                        tool.name,
                        args,
                        constraint_param=arg_name,
                        constraint=constraint,
                        start_ns=start_ns,
                    )

        # All checks passed
        self._audit("tool_allowed", tool.name, args, warrant)
        if self._control_plane is not None:
            latency_us = (time.perf_counter_ns() - start_ns) // 1000
            warrant_id = ""
            if warrant is not None:
                _wid = getattr(warrant, "id", None)
                if _wid is not None:
                    warrant_id = _wid.hex() if hasattr(_wid, "hex") else str(_wid)
            pseudo = EnforcementResult(
                allowed=True,
                warrant_id=warrant_id,
                tool=tool.name,
                arguments=args,
            )
            try:
                self._control_plane.emit_for_enforcement(pseudo, latency_us=latency_us)
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", tool.name, exc_info=True)
        return None  # Proceed with tool execution

    async def async_before_tool(
        self,
        tool: "BaseTool",
        args: Dict[str, Any],
        tool_context: "ToolContext",
    ) -> Optional[Dict[str, Any]]:
        """
        Async ADK before_tool_callback.

        Uses ``enforce_tool_call_async`` for Tier 2 warrant authorization,
        allowing async approval handlers to be awaited natively.
        Register this as ``before_tool_callback`` on async ADK agents.

        Returns:
            None: Allow tool execution
            Dict: Skip tool, use this as result (denial message)
        """
        import time
        start_ns = time.perf_counter_ns()

        skill_name = self._skill_map.get(tool.name, tool.name)
        validation_args = self._remap_args(skill_name, args)

        try:
            warrant, warrant_chain = self._get_warrant_and_chain(tool_context)
        except ConfigurationError as e:
            return self._deny(f"Invalid warrant: {e}", tool.name, args, start_ns=start_ns)
        use_direct_constraints = warrant is None and (self._constraints or self._allow_tools)

        if warrant is None and not use_direct_constraints:
            return self._deny("No warrant or constraints available", tool.name, args,
                              start_ns=start_ns)

        if warrant is not None and self._require_pop:
            if self._signing_key is None:
                raise MissingSigningKeyError()

            try:
                bound_warrant = warrant.bind(self._signing_key)

                try:
                    result = await enforce_tool_call_async(
                        tool_name=skill_name,
                        tool_args=validation_args,
                        bound_warrant=bound_warrant,
                        trusted_roots=resolve_trusted_roots(self._trusted_roots),
                        approval_handler=self._approval_handler,
                        approvals=self._approvals,
                        warrant_chain=warrant_chain,
                        defaults=self._tool_defaults(tool, skill_name, args),
                    )
                except (
                    ApprovalDenied,
                    ApprovalExpired,
                    ApprovalRequired,
                    ApprovalVerificationError,
                    InvalidApproval,
                ) as e:
                    # The shared path raises approval failures instead of
                    # returning a denial. Deny the call the same way as any
                    # other, instead of letting the exception end the run.
                    reason = _approval_denial_reason(e)
                    cp_emitted = self._collect_approval_denial_receipt(
                        e, reason, skill_name, validation_args, bound_warrant, warrant_chain, start_ns
                    )
                    return self._deny(
                        reason, tool.name, args, start_ns=start_ns, _cp_already_emitted=cp_emitted
                    )

                if self._control_plane is not None:
                    latency_us = (time.perf_counter_ns() - start_ns) // 1000
                    _warrant_stack = None
                    try:
                        from tenuo_core import encode_warrant_stack
                        _warrant_stack = encode_warrant_stack([*(warrant_chain or []), bound_warrant.warrant])
                    except Exception:
                        logger.warning(
                            "encode_warrant_stack failed; warrant stack will be missing "
                            "from control plane event for '%s'",
                            skill_name,
                            exc_info=True,
                        )
                    try:
                        self._control_plane.emit_for_enforcement(
                            result, chain_result=result.chain_result,
                            latency_us=latency_us,
                            warrant_stack_override=_warrant_stack,
                        )
                    except Exception:
                        logger.warning(
                            "Control plane emission failed for '%s'; audit event lost",
                            skill_name,
                            exc_info=True,
                        )

                if not result.allowed:
                    if result.error_type == "expired":
                        return self._deny("Warrant expired", tool.name, args,
                                          start_ns=start_ns, _cp_already_emitted=True)
                    if result.error_type == "insufficient_approvals":
                        return self._deny_insufficient_approvals(
                            result, tool.name, args,
                            start_ns=start_ns, _cp_already_emitted=True,
                        )
                    reason, constraint_param, constraint = self._denial_info_for(
                        result, warrant, skill_name, validation_args
                    )
                    return self._deny(
                        f"Authorization failed: {reason}",
                        tool.name,
                        args,
                        constraint_param=constraint_param,
                        constraint=constraint,
                        start_ns=start_ns,
                        _cp_already_emitted=True,
                    )

                self._audit_tier2_allow(result, tool.name, args, warrant)
                return None

            except AttributeError as e:
                logger.warning(f"Warrant missing required methods: {e}")
                return self._deny(
                    f"Warrant type doesn't support PoP: {type(warrant).__name__}",
                    tool.name,
                    args,
                )

        # Reuse this hook's resolved warrant; never query the resolver twice.
        return self._before_tool_tier1(tool, args, warrant, skill_name, validation_args, start_ns=start_ns)

    def after_tool(
        self,
        tool: "BaseTool",
        args: Dict[str, Any],
        tool_context: "ToolContext",
        result: Any,
    ) -> Optional[Any]:
        """
        ADK after_tool_callback for audit logging.

        Returns:
            None: Use original result
            Any: Replace result (not used here)
        """
        if self._audit_log is None:
            return None
        try:
            warrant = self._get_warrant(tool_context)
        except ConfigurationError:
            warrant = None
        self._audit("tool_completed", tool.name, args, warrant, result=result)
        return None

    # -------------------------------------------------------------------------
    # Internal Helpers
    # -------------------------------------------------------------------------

    def _get_warrant(self, tool_context: Optional["ToolContext"]) -> Optional["Warrant"]:
        """Get the leaf warrant from instance or session state."""
        return self._get_warrant_and_chain(tool_context)[0]

    def _get_warrant_and_chain(
        self, tool_context: Optional["ToolContext"]
    ) -> tuple[Optional["Warrant"], Optional[List["Warrant"]]]:
        """Get ``(leaf, parents)`` from instance or session state.

        A session-state value may be a Warrant, a base64 warrant or WarrantStack
        string, or a root-first list of warrants (optionally wrapped in a
        ScopedWarrant). Parents carried by a state stack take precedence over
        the constructor ``warrant_chain``, which is the default for state
        warrants that carry none. ``parents`` is None when neither supplies
        any, leaving any ambient ``chain_scope()`` in effect.

        Raises:
            ConfigurationError: If a state token does not decode, or a
                ScopedWarrant in state belongs to a different agent.
        """
        if self._warrant is not None:
            return self._warrant, self._warrant_chain
        value = None
        if self._warrant_resolver is not None:
            # The resolver is the only source: session state is not consulted.
            try:
                value = self._warrant_resolver(tool_context)
            except Exception as e:
                # Tool denials are returned to the model. Keep backend details
                # only in the exception cause available to the host.
                raise ConfigurationError("warrant_resolver failed") from e
            if value is None:
                raise ConfigurationError("warrant_resolver returned no warrant")
        elif self._warrant_key and tool_context:
            # Check session_state (standard) then state (fallback)
            if hasattr(tool_context, "session_state"):
                value = tool_context.session_state.get(self._warrant_key)
            elif hasattr(tool_context, "state"):
                value = tool_context.state.get(self._warrant_key)
            if value is not None and not self._warned_state_warrant:
                self._warned_state_warrant = True
                logger.warning(
                    "Tenuo is reading the warrant from session state key %r. Tools and "
                    "whoever starts the run can write session state and so replace the "
                    "warrant; pass warrant_resolver= to read it from a trusted source.",
                    self._warrant_key,
                )
        if value is None:
            return None, None
        if hasattr(value, "valid_for_agent"):
            # A ScopedWarrant is only valid for its agent. Check it here too,
            # not only in TenuoPlugin, so a guard used as an agent's
            # before_tool_callback never runs on another agent's warrant.
            agent_name = getattr(tool_context, "agent_name", None)
            if not agent_name or not value.valid_for_agent(agent_name):
                raise ConfigurationError("the session warrant is scoped to a different agent")
            # Unwrap a ScopedWarrant around a stack token or list. One around
            # a Warrant stays as is, since it delegates attribute access.
            inner = getattr(value, "warrant", None)
            if isinstance(inner, (str, list, tuple)):
                value = inner
        leaf, parents = split_presented_warrant(value)
        return leaf, (parents if parents is not None else self._warrant_chain)

    def _check_expiry(self, warrant: Any) -> bool:
        """Check if warrant is expired.

        Returns True if expired, False if valid or unknown.
        Fails closed on exceptions (treats as expired).
        """
        try:
            # Prefer the canonical is_expired() method from the Rust core.
            # For a real Warrant object, warrant.is_expired is a callable method;
            # for PropertyMock-based test doubles, accessing it returns a bool directly.
            # Fall back to the .expired property (added by warrant_ext).
            is_expired_attr = getattr(warrant, "is_expired", None)
            if callable(is_expired_attr):
                return is_expired_attr()
            if is_expired_attr is not None:
                return bool(is_expired_attr)

            expired_prop = getattr(warrant, "expired", None)
            if expired_prop is not None:
                return bool(expired_prop)

            return False
        except Exception as e:
            # Fail closed: treat any exception as expired
            logger.warning(f"Expiry check failed: {e} - treating as expired")
            return True

    def _skill_granted(self, warrant: Any, skill_name: str) -> bool:
        """Check if skill is granted in warrant."""
        return skill_name in self._get_granted_skills(warrant)

    def _tool_defaults(self, tool: Any, skill_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """Values the tool's function will use for arguments this call leaves out."""
        from tenuo._defaults import COMPUTED, callable_defaults

        func = getattr(tool, "func", None)
        if not callable(func):
            return {}
        found = callable_defaults(func, args, skip=("tool_context", "self"))
        # Name each default as the warrant does. Two defaults that end up under
        # one name cannot both be checked, so that name needs a sent value.
        mapping = self._arg_map.get(skill_name, {})
        named: Dict[str, Any] = {}
        for name, value in found.items():
            target = mapping.get(name, name)
            named[target] = COMPUTED if target in named else value
        return named

    def _denial_info_for(self, result: Any, warrant: Any, skill_name: str, validation_args: Dict[str, Any]) -> tuple:
        """Reason, argument and constraint for a denial by the shared check."""
        violated = getattr(result, "constraint_violated", None)
        if violated and violated not in validation_args and getattr(result, "denial_reason", None):
            # Refused over a value the call did not send, the tool's default:
            # only the check's own reason names it.
            return result.denial_reason, violated, None
        return self._get_denial_info(warrant, skill_name, validation_args)

    def _remap_args(self, skill_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        """
        Remap tool arguments to constraint parameter names.

        SECURITY: Detects suspicious cases where both original and remapped
        argument names are present (potential validation bypass attempt).
        """
        validation_args = args.copy()
        if skill_name in self._arg_map:
            mapping = self._arg_map[skill_name]

            # SECURITY: Reject dual-parameter attack — both original and remapped names present.
            # An adversary could supply both to confuse which value gets validated vs. executed.
            for tool_arg, constraint_arg in mapping.items():
                if tool_arg in args and constraint_arg in args and tool_arg != constraint_arg:
                    raise ToolAuthorizationError(
                        f"Both original ('{tool_arg}') and remapped ('{constraint_arg}') "
                        f"argument names present in call to '{skill_name}' — "
                        "possible validation bypass attempt.",
                        skill_name,
                        args,
                    )

            for tool_arg, constraint_arg in mapping.items():
                if tool_arg in args:
                    validation_args[constraint_arg] = args[tool_arg]
                    # Remove the old key to prevent zero-trust rejection
                    if tool_arg != constraint_arg:
                        validation_args.pop(tool_arg, None)
        return validation_args

    def _get_denial_reason(self, warrant: Any, skill_name: str, args: Dict[str, Any]) -> str:
        """Get detailed denial reason using why_denied (debug method)."""
        reason, _, _ = self._get_denial_info(warrant, skill_name, args)
        return reason

    def _get_denial_info(self, warrant: Any, skill_name: str, args: Dict[str, Any]) -> tuple:
        """Get denial info including constraint details for hints.

        Returns:
            tuple of (reason_string, constraint_param, constraint_object)
        """
        try:
            why = warrant.why_denied(skill_name, args)
            if why.denied:
                status_str = str(why)
                constraint_param = getattr(why, "field", None)
                constraint = None

                # Try to get the constraint from the warrant
                if constraint_param:
                    caps = getattr(warrant, "capabilities", {})
                    if skill_name in caps:
                        constraint = caps[skill_name].get(constraint_param)

                if hasattr(why, "deny_code"):
                    reason = why.deny_code
                    if constraint_param:
                        reason += f" (field: {constraint_param})"
                    if hasattr(why, "suggestion") and why.suggestion:
                        reason += f" - {why.suggestion}"
                    return reason, constraint_param, constraint
                return status_str, constraint_param, constraint
        except Exception as e:
            logger.debug(f"why_denied() failed: {e}")
        return "not authorized", None, None

    def _deny_insufficient_approvals(
        self,
        result: EnforcementResult,
        tool_name: str,
        args: Dict[str, Any],
        *,
        start_ns: Optional[int] = None,
        _cp_already_emitted: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Handle partial multi-sig with structured got/need for retry loops."""
        meta = result.approval_metadata or {}
        got = meta.get("got", 0)
        need = meta.get("need", 0)
        reason = result.denial_reason or f"Insufficient approvals: got {got}, need {need}"

        if self._observing():
            self._observe_denial(tool_name, args, reason, error_type="insufficient_approvals")
            if self._control_plane is not None and not _cp_already_emitted:
                self._emit_control_plane_denial(
                    reason,
                    tool_name,
                    args,
                    start_ns=start_ns,
                    error_type="insufficient_approvals",
                    observed=True,
                )
            return None

        self._audit("tool_denied", tool_name, args, reason=reason)

        if self._on_denial == "raise":
            raise InsufficientApprovals(
                required=need,
                received=got,
                detail=reason,
            )

        message = reason if self._denial_detail == "full" else "Insufficient approvals."
        return {
            "error": "insufficient_approvals",
            "message": message,
            "got": got,
            "need": need,
            "details": reason if self._denial_detail == "full" else None,
        }

    def _collect_approval_denial_receipt(
        self,
        error: BaseException,
        reason: str,
        tool_name: str,
        args: Dict[str, Any],
        bound_warrant: Any,
        warrant_chain: Optional[List[Any]],
        start_ns: Optional[int],
    ) -> bool:
        """Collect evidence when ADK turns approval flow control into a denial."""
        if isinstance(error, ApprovalDenied):
            error_type = "approval_denied"
        elif isinstance(error, ApprovalRequired):
            error_type = "approval_required"
        else:
            error_type = "approval_verification_failed"

        result = None
        try:
            authorizer = None
            roots = resolve_trusted_roots(self._trusted_roots)
            if roots:
                from tenuo_core import Authorizer

                authorizer = Authorizer(trusted_roots=roots)
                from tenuo.runtime import apply_runtime_revocation

                apply_runtime_revocation(authorizer)
            result = EnforcementResult(
                allowed=False,
                warrant_id=str(getattr(bound_warrant, "id", "")),
                tool=tool_name,
                arguments=args,
                denial_reason=reason,
                error_type=error_type,
                presented_chain=[*_resolve_presented_parents(warrant_chain), bound_warrant.warrant],
                pop_auth_args=args,
                authorizer=authorizer,
            )
            from tenuo.receipts import collect_enforcement_receipt

            collect_enforcement_receipt(result)
        except Exception:
            logger.warning("Approval denial receipt collection failed for '%s'", tool_name, exc_info=True)
        if self._control_plane is None or result is None:
            return False
        try:
            import time
            from tenuo_core import encode_warrant_stack

            latency_us = ((time.perf_counter_ns() - start_ns) // 1000) if start_ns is not None else 0
            stack = encode_warrant_stack(result.presented_chain)
            self._control_plane.emit_for_enforcement(
                result,
                latency_us=latency_us,
                warrant_stack_override=stack,
            )
            return True
        except Exception:
            logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)
            return False

    def _deny(
        self,
        reason: str,
        tool_name: str,
        args: Dict[str, Any],
        *,
        constraint_param: Optional[str] = None,
        constraint: Optional[Any] = None,
        start_ns: Optional[int] = None,
        _cp_already_emitted: bool = False,
    ) -> Optional[Dict[str, Any]]:
        """Handle denial based on on_denial setting."""
        # Observe mode (global) or this guard's dry_run: log but don't block
        if self._observing():
            self._observe_denial(tool_name, args, reason, constraint_param=constraint_param)
            if self._control_plane is not None and not _cp_already_emitted:
                self._emit_control_plane_denial(
                    reason,
                    tool_name,
                    args,
                    start_ns=start_ns,
                    constraint_param=constraint_param,
                    observed=True,
                )
            return None

        self._audit("tool_denied", tool_name, args, reason=reason)

        if self._control_plane is not None and not _cp_already_emitted:
            self._emit_control_plane_denial(
                reason,
                tool_name,
                args,
                start_ns=start_ns,
                constraint_param=constraint_param,
            )

        if self._on_denial == "raise":
            raise ToolAuthorizationError(reason, tool_name, args)

        # Construct user-facing message based on detail level
        if self._denial_detail == "full":
            message = f"Authorization denied: {reason}"
        elif self._denial_detail == "minimal":
            message = "Authorization denied."
        else:
            message = "Access denied."

        result: Dict[str, Any] = {
            "error": "authorization_denied",
            "message": message,
            "details": reason if self._denial_detail == "full" else None,
        }

        # Add hints if enabled
        if self._include_hints:
            from .helpers import generate_hints

            hints = generate_hints(
                tool_name=tool_name,
                args=args,
                warrant=self._warrant,
                constraint_param=constraint_param,
                constraint=constraint,
            )
            if hints:
                result["hints"] = hints

        return result

    def _emit_control_plane_denial(
        self,
        reason: str,
        tool_name: str,
        args: Dict[str, Any],
        *,
        start_ns: Optional[int] = None,
        constraint_param: Optional[str] = None,
        error_type: Optional[str] = None,
        observed: bool = False,
    ) -> None:
        """Emit a locally produced denial, including observe-mode decisions."""
        import time

        control_plane = self._control_plane
        if control_plane is None:
            return
        latency_us = ((time.perf_counter_ns() - start_ns) // 1000) if start_ns is not None else 0
        warrant_id = ""
        if self._warrant is not None:
            _wid = getattr(self._warrant, "id", None)
            if _wid is not None:
                warrant_id = _wid.hex() if hasattr(_wid, "hex") else str(_wid)
        pseudo = EnforcementResult(
            allowed=False,
            observed=observed,
            warrant_id=warrant_id,
            tool=tool_name,
            denial_reason=reason,
            error_type=error_type,
            constraint_violated=constraint_param,
            arguments=args,
        )
        try:
            control_plane.emit_for_enforcement(pseudo, latency_us=latency_us)
        except Exception:
            logger.warning("Control plane emission failed for '%s'; audit event lost", tool_name, exc_info=True)

    def _observing(self) -> bool:
        """True when denials should be recorded but not enforced.

        ``dry_run`` is observe mode scoped to this guard; global observe mode
        (``tenuo.configure(mode="observe")``) applies to every guard.
        """
        return self._dry_run or not should_block_violation()

    def _observe_denial(
        self,
        tool_name: str,
        args: Dict[str, Any],
        reason: str,
        *,
        constraint_param: Optional[str] = None,
        error_type: Optional[str] = None,
    ) -> None:
        """Record a would-deny the same way as the shared observe mode."""
        warrant_id = None
        if self._warrant is not None:
            _wid = getattr(self._warrant, "id", None)
            if _wid is not None:
                warrant_id = _wid.hex() if hasattr(_wid, "hex") else str(_wid)
        _log_observed_denial(
            EnforcementResult(
                allowed=False,
                tool=tool_name,
                arguments=args,
                denial_reason=reason,
                constraint_violated=constraint_param,
                error_type=error_type,
                warrant_id=warrant_id,
            )
        )
        # Event name kept for existing audit consumers; ``observed`` matches
        # the field other adapters use.
        self._audit("tool_dry_run_denied", tool_name, args, reason=reason, observed=True)

    def _audit_tier2_allow(self, result: EnforcementResult, tool_name: str, args: Dict[str, Any], warrant: Any) -> None:
        """Audit a Tier 2 decision the shared path returned as allowed.

        In observe mode the shared path returns allowed=True, observed=True
        for a denial it already logged; record that as an observed denial, not
        as an allow.
        """
        if getattr(result, "observed", False):
            self._audit(
                "tool_dry_run_denied",
                tool_name,
                args,
                warrant,
                reason=result.denial_reason or "",
                observed=True,
            )
        else:
            self._audit("tool_allowed", tool_name, args, warrant)

    def _audit(
        self,
        event: str,
        tool_name: str,
        args: Dict[str, Any],
        warrant: Optional[Any] = None,
        **extra,
    ) -> None:
        """Write audit event."""
        if self._audit_log is None:
            return

        try:
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "event": event,
                "tool": tool_name,
                "args": (
                    {k: "[REDACTED]" for k in args}
                    if self._redact_args_in_logs
                    else {k: str(v)[:100] for k, v in args.items()}
                ),
                **extra,
            }

            if warrant:
                warrant_id: Any = getattr(warrant, "id", None)
                iss: Any = getattr(warrant, "issuer", None)
                if warrant_id is not None and hasattr(warrant_id, "hex"):
                    warrant_id = warrant_id.hex()
                if iss is not None and hasattr(iss, "hex"):
                    iss = iss.hex()
                record["warrant"] = {
                    "id": str(warrant_id) if warrant_id else None,
                    "iss": str(iss) if iss else None,
                }

            if hasattr(self._audit_log, "write"):
                self._audit_log.write(json.dumps(record) + "\n")
                self._audit_log.flush()
        except Exception as e:
            logger.error(
                "Audit event lost for tool '%s': %s. "
                "Authorization decision was %s but cannot be recorded.",
                tool_name,
                e,
                event,
                exc_info=True,
            )

    def close(self):
        """Clean up resources (e.g., audit log file handle)."""
        if self._owns_audit_log and hasattr(self._audit_log, "close"):
            self._audit_log.close()

    def __del__(self):
        """Safety net: close audit file handle if caller forgot close()/context manager."""
        if getattr(self, "_owns_audit_log", False) and hasattr(
            getattr(self, "_audit_log", None), "close"
        ):
            try:
                self._audit_log.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


# =============================================================================
# Builder Pattern
# =============================================================================


class GuardBuilder:
    """
    Fluent builder for TenuoGuard.

    Provides a cleaner API for configuring TenuoGuard with method chaining.

    Usage (Tier 2 - With Warrant):
        from tenuo.google_adk import GuardBuilder

        guard = (GuardBuilder()
            .with_warrant(my_warrant, agent_key)
            .map_skill("read_file_tool", "read_file", path="file_path")
            .on_denial("raise")
            .build())

    Usage (Tier 1 - Direct Constraints, no warrant):
        from tenuo.google_adk import GuardBuilder
        from tenuo.constraints import Subpath, UrlSafe

        guard = (GuardBuilder()
            .allow("read_file", path=Subpath("/data"))
            .allow("web_search", url=UrlSafe(allow_domains=["example.com"]))
            .build())

        # Note: Tools not in .allow() are denied by default (explicit grants)

        agent = Agent(
            tools=guard.filter_tools([read_file, search]),
            before_tool_callback=guard.before_tool,
        )
    """

    def __init__(self):
        """Initialize builder with defaults."""
        self._warrant: Optional["Warrant"] = None
        self._warrant_chain: Optional[List["Warrant"]] = None
        self._signing_key: Optional["SigningKey"] = None
        self._warrant_key: Optional[str] = None
        self._warrant_resolver: Optional[Callable[[Any], Any]] = None
        self._skill_map: Dict[str, str] = {}
        self._arg_map: Dict[str, Dict[str, str]] = {}
        self._constraints: Dict[str, Dict[str, Any]] = {}  # Direct constraints
        self._allow_tools: List[str] = []  # Allowlist (explicit grants only)
        self._denial_detail: str = "full"
        self._on_denial: str = "return"
        self._require_pop: bool = True
        self._dry_run: bool = False
        self._include_hints: bool = True
        self._audit_log: Union[None, str, Any] = None
        self._approval_handler: Optional[Any] = None
        self._approvals = None
        self._control_plane: Optional[Any] = None
        self._trusted_roots: Optional[List[Any]] = None

    @classmethod
    def from_tools(cls, tools: List[Callable]) -> "GuardBuilder":
        """
        Create GuardBuilder by extracting constraints from decorated tools.

        Convenience method for use with @guard_tool decorator.

        Args:
            tools: List of tool functions decorated with @guard_tool

        Returns:
            GuardBuilder with extracted constraints

        Example:
            @guard_tool(path=Subpath("/data"))
            def read_file(path: str):
                ...

            guard = GuardBuilder.from_tools([read_file]).build()
        """
        from .decorators import extract_constraints, is_guarded

        builder = cls()
        for tool in tools:
            if is_guarded(tool):
                tool_name = getattr(tool, "name", getattr(tool, "__name__", str(tool)))
                constraints = extract_constraints(tool)
                if constraints:
                    builder.allow(tool_name, **constraints)
        return builder

    def with_control_plane(self, control_plane: Any) -> "GuardBuilder":
        """
        Attach a control plane client for audit event streaming.

        Every allow and deny decision will be emitted to the control plane
        for real-time observability and non-repudiation.

        Args:
            control_plane: A :class:`tenuo.control_plane.ControlPlaneClient` instance,
                           or ``tenuo.control_plane.get_client()`` singleton.

        Returns:
            self for chaining

        Example:
            from tenuo.control_plane import connect

            cp = connect()
            guard = (GuardBuilder()
                .with_warrant(my_warrant, agent_key)
                .with_control_plane(cp)
                .build())
        """
        self._control_plane = control_plane
        return self

    def with_warrant(
        self,
        warrant: "Warrant",
        signing_key: Optional["SigningKey"] = None,
        *,
        warrant_chain: Optional[List["Warrant"]] = None,
    ) -> "GuardBuilder":
        """
        Set the warrant and optional signing key for PoP.

        A delegated warrant only verifies when its path back to a trusted root
        is presented with it. Pass the parents as ``warrant_chain``, or pass
        the whole chain as ``warrant`` in one token: an encoded WarrantStack
        string or a root-first list of warrants (the last one is the leaf).

        Args:
            warrant: The warrant to use for authorization, or the whole chain
                as a WarrantStack string or root-first list
            signing_key: Signing key for Proof-of-Possession (recommended)
            warrant_chain: Parent warrants of a delegated ``warrant``,
                root-first and excluding the leaf. Verified on the Tier 2 path,
                which the builder always uses for a warrant; a ``TenuoGuard``
                constructed with ``require_pop=False`` stays Tier 1 and does
                not cryptographically verify the chain.

        Returns:
            self for chaining

        Raises:
            ConfigurationError: If a stack and ``warrant_chain`` are both given,
                or a token does not decode
        """
        self._warrant, self._warrant_chain = split_presented_warrant(warrant, warrant_chain)
        if signing_key is not None:
            self._signing_key = signing_key
        return self

    def warrant_key(self, key: str) -> "GuardBuilder":
        """
        Set the session state key for dynamic warrant lookup.

        Args:
            key: The key to look up in ToolContext.state

        Returns:
            self for chaining
        """
        self._warrant_key = key
        return self

    def warrant_resolver(self, resolver: Callable[[Any], Any]) -> "GuardBuilder":
        """
        Set a callable that returns the warrant for each tool call.

        The resolver receives the ADK ``ToolContext`` and returns the warrant
        from a source the model cannot write (for example a server-side store
        keyed by ``tool_context.user_id``), or ``None`` to deny the call even
        with local allow rules. Cannot be combined with a static warrant.
        When set, session state is not consulted.

        Returns:
            self for chaining
        """
        self._warrant_resolver = resolver
        return self

    def allow(self, tool_name: str, **constraints: Any) -> "GuardBuilder":
        """
        Allow a tool with optional constraints (Tier 1 guardrails).

        This defines constraints directly in the guard without a warrant.
        Use it when trusted application code owns the policy.

        Args:
            tool_name: The tool/skill name to allow
            **constraints: Constraint objects for each parameter
                          e.g., path=Subpath("/data"), url=UrlSafe()

        Returns:
            self for chaining

        Example:
            from tenuo.constraints import Subpath, UrlSafe, Pattern

            guard = (GuardBuilder()
                .allow("read_file", path=Subpath("/data"))
                .allow("search", query=Pattern("*"))
                .allow("fetch_url", url=UrlSafe(allow_domains=["api.example.com"]))
                .build())
        """
        # Deduplicate - don't add same tool twice
        if tool_name not in self._allow_tools:
            self._allow_tools.append(tool_name)
        if constraints:
            # Merge constraints if tool already has some
            if tool_name in self._constraints:
                self._constraints[tool_name].update(constraints)
            else:
                self._constraints[tool_name] = constraints
        return self

    def map_skill(
        self,
        tool_name: str,
        skill_name: str,
        **arg_mapping: str,
    ) -> "GuardBuilder":
        """
        Map a tool name to a warrant skill, with optional argument mapping.

        SECURITY WARNING - Argument Remapping Limitation:
            arg_map is for validation mapping only. ADK's before_tool callback
            cannot modify the arguments passed to the tool. This can cause
            validation bypass if an attacker sends both the original and
            remapped parameter names.

            Attack scenario:
                Configuration: .map_skill("read_file", "read_file", path="file_path")
                Attacker sends: {"file_path": "/etc/passwd", "path": "/data/safe.txt"}
                Validation checks: path="/data/safe.txt" ✅ (passes)
                Tool receives: file_path="/etc/passwd" ❌ (bypasses constraint!)

        RECOMMENDATION:
            Use GuardBuilder.allow() instead, which validates on the tool's
            actual parameter names:

            SECURE:
                .allow("read_file", file_path=Subpath("/data"))

            INSECURE:
                .map_skill("read_file", "read_file", path="file_path")

            Only use map_skill() if:
            - You control the tool implementation and know it ignores extra args
            - You're mapping between truly different names (e.g., ADK tool wrapper
              that translates parameter names before calling the real tool)

        Args:
            tool_name: The ADK tool function/class name
            skill_name: The warrant skill name
            **arg_mapping: Map constraint param names to tool arg names
                          e.g., path="file_path" means constraint param "path"
                          corresponds to tool arg "file_path"

        Returns:
            self for chaining

        Example:
            .map_skill("read_file_tool", "read_file", path="file_path")
            # Maps: read_file_tool → read_file skill
            # Maps: constraint param "path" → tool arg "file_path"
        """
        self._skill_map[tool_name] = skill_name
        if arg_mapping:
            # Reverse the mapping: constraint_name -> tool_arg_name
            # becomes tool_arg_name -> constraint_name for arg_map
            self._arg_map[skill_name] = {v: k for k, v in arg_mapping.items()}
        return self

    def on_denial(self, mode: str) -> "GuardBuilder":
        """
        Set denial handling mode.

        Args:
            mode: "return" (return error dict) or "raise" (raise exception)

        Returns:
            self for chaining
        """
        if mode not in ("return", "raise"):
            raise ValueError(f"on_denial must be 'return' or 'raise', got {mode!r}")
        self._on_denial = mode
        return self

    def detail_level(self, level: str) -> "GuardBuilder":
        """
        Set denial message detail level.

        Args:
            level: "full", "minimal", or "silent"

        Returns:
            self for chaining
        """
        if level not in ("full", "minimal", "silent"):
            raise ValueError(f"detail_level must be 'full', 'minimal', or 'silent', got {level!r}")
        self._denial_detail = level
        return self

    def dry_run(self, enabled: bool = True) -> "GuardBuilder":
        """
        Enable dry run mode (log denials but don't block).

        Args:
            enabled: Whether to enable dry run

        Returns:
            self for chaining
        """
        self._dry_run = enabled
        return self

    def audit_log(self, log: Union[str, Any]) -> "GuardBuilder":
        """
        Set audit log destination.

        Args:
            log: File path or file-like object

        Returns:
            self for chaining
        """
        self._audit_log = log
        return self

    def no_hints(self) -> "GuardBuilder":
        """
        Disable recovery hints in denial messages.

        Returns:
            self for chaining
        """
        self._include_hints = False
        return self

    def on_approval(self, handler: Any) -> "GuardBuilder":
        """Set the handler invoked when a tool call requires approval.

        Args:
            handler: Callable that receives an ApprovalRequest and returns
                a SignedApproval (or raises ApprovalDenied).

        Returns:
            self for chaining
        """
        self._approval_handler = handler
        return self

    def with_approvals(self, approvals: Any) -> "GuardBuilder":
        self._approvals = approvals
        return self

    def with_trusted_roots(self, trusted_roots: List[Any]) -> "GuardBuilder":
        """Set trusted issuer public keys for cryptographic chain-of-trust verification.

        Required for Tier 2 (PoP) authorization.  The Rust ``Authorizer`` verifies
        that the warrant was issued by one of these keys, closing the self-signed
        trust gap.  Always supply in production.

        Args:
            trusted_roots: List of ``tenuo_core.PublicKey`` objects representing
                           trusted warrant issuers (e.g. your control-plane key).

        Returns:
            self for chaining

        Example:
            guard = (
                GuardBuilder()
                .with_warrant(warrant, agent_key)
                .with_trusted_roots([control_plane_key.public_key])
                .build()
            )
        """
        self._trusted_roots = list(trusted_roots)
        return self

    def build(self) -> TenuoGuard:
        """
        Build the TenuoGuard instance.

        Returns:
            Configured TenuoGuard

        Raises:
            MissingSigningKeyError: If require_pop is True but no signing_key provided
        """
        if self._require_pop and self._signing_key is None and self._warrant is not None:
            raise MissingSigningKeyError()

        return TenuoGuard(
            warrant=self._warrant,
            signing_key=self._signing_key,
            warrant_key=self._warrant_key,
            skill_map=self._skill_map,
            arg_map=self._arg_map,
            constraints=self._constraints,
            allow_tools=self._allow_tools,
            denial_detail=self._denial_detail,
            on_denial=self._on_denial,
            require_pop=self._require_pop,
            dry_run=self._dry_run,
            include_hints=self._include_hints,
            audit_log=self._audit_log,
            approval_handler=self._approval_handler,
            approvals=self._approvals,
            control_plane=self._control_plane,
            trusted_roots=self._trusted_roots,
            warrant_chain=self._warrant_chain,
            warrant_resolver=self._warrant_resolver,
        )
