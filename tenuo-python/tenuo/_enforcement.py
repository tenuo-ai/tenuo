"""
Tenuo Enforcement - Shared authorization logic for all integrations.

This module provides the core enforcement primitives used by:
- TenuoMiddleware (LangChain/LangGraph)
- TenuoToolNode (LangGraph legacy)
- guard() decorator (FastAPI, CrewAI)
- SecureMCPClient (MCP)

Architecture:
    ┌─────────────────────────────────────────────────────────────┐
    │                    Python Layer                              │
    │  ┌─────────────────────────────────────────────────────────┐│
    │  │ Policy Checks (non-security-critical)                   ││
    │  │ - Application-level tool allowlist (allowed_tools)      ││
    │  │ - Critical tool schema requirements (ToolSchema)        ││
    │  │ - UX tool filtering (filter_tools_by_warrant)           ││
    │  └─────────────────────────────────────────────────────────┘│
    └──────────────────────────┬──────────────────────────────────┘
                               │
                               ▼
    ┌─────────────────────────────────────────────────────────────┐
    │                    Rust Core (tenuo_core)                    │
    │  ┌─────────────────────────────────────────────────────────┐│
    │  │ Security-Critical Enforcement                           ││
    │  │ - Warrant expiration check                              ││
    │  │ - Tool in warrant (including wildcard *)                ││
    │  │ - Proof-of-Possession signature verification            ││
    │  │ - Constraint satisfaction (Range, Pattern, etc.)        ││
    │  └─────────────────────────────────────────────────────────┘│
    └─────────────────────────────────────────────────────────────┘

IMPORTANT: This module requires BoundWarrant instances. Plain Warrant objects
cannot perform Proof-of-Possession signing and are not accepted.

All cryptographic and security-critical checks are performed by the Rust core.
Python-side checks are for UX/policy only and can be bypassed if needed.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, cast

if TYPE_CHECKING:
    from .approval import ApprovalHandler

from .bound_warrant import BoundWarrant
from .exceptions import (
    ApprovalExpired,
    ApprovalGateTriggered,
    ConfigurationError,
    ConstraintViolation,
    ExpiredError,
    InsufficientApprovals,
    InvalidApproval,
    MissingSignature,
    RevokedError,
    SignatureInvalid,
    SignatureMismatch,
    TenuoError,
    ToolNotAuthorized,
    UntrustedRoot,
)
from .approval import ApprovalDenied, ApprovalRequired, ApprovalVerificationError
from .schemas import TOOL_SCHEMAS, ToolSchema

logger = logging.getLogger("tenuo.enforcement")


# =============================================================================
# Result Types
# =============================================================================


@dataclass
class EnforcementResult:
    """
    Result of authorization enforcement.

    Attributes:
        allowed: Whether the tool call is authorized
        tool: Name of the tool that was checked
        arguments: Arguments that were passed to the tool
        denial_reason: Human-readable reason for denial (if not allowed)
        constraint_violated: Which constraint failed (if applicable)
        error_type: Structured error category (e.g. "expired", "tool_not_allowed",
            "insufficient_approvals").  When ``error_type`` is
            ``"insufficient_approvals"``, ``approval_metadata`` carries the
            structured counts needed to build a retry-with-approval loop.
        warrant_id: ID of the warrant for audit correlation
        chain_result: Rust ``ChainVerificationResult`` from ``authorize_one`` /
            ``check_chain``.  Present only on successful authorization.
            Pass to ``emit_for_enforcement(chain_result=...)`` so receipts
            are signed with Rust-attested fields (approvals, warrant stack,
            root issuer) instead of Python-supplied metadata.
        presented_chain: Warrants presented with the call, kept on denials so a
            refusal can still be receipted. Structural refusals — no warrant at
            all, or bytes that would not decode — have nothing to present and
            leave this ``None``.
        verified_pop: Holder proof-of-possession, only when it verified before
            the failure.
        authorizer: Rust ``Authorizer`` instance that produced ``chain_result``.
            ControlPlaneClient uses this to bind receipt trust commitments
            automatically, so hosts do not need a separate manual
            ``bind_authorizer()`` step before receipt emission.
        approval_metadata: Populated when ``error_type == "insufficient_approvals"``.
            Contains ``{"got": int, "need": int}`` so callers can tell "re-submit
            with more approvals" from a flat scope denial without parsing the
            human-readable ``denial_reason``.
        idempotency_key: Hex key naming this approved authorization (request
            hash plus approvals), for downstream deduplication. ``None`` unless
            approvals were verified. Also kept on ``approval_consumed`` denials
            so a retry can look the action up downstream. This is the reliable
            source; ``current_idempotency_key()`` is a convenience for paths
            that enforce one call and then run it.
        approval_reservation: :class:`~tenuo.consumption.ApprovalReservation`
            when a consumption store reserved this call's approvals.
        observed: True when the decision was a denial that observe mode let
            through. ``allowed`` is then True, the denial fields stay populated,
            and receipts / control-plane events still record the denial.
    """

    allowed: bool
    tool: str
    arguments: Dict[str, Any]
    denial_reason: Optional[str] = None
    constraint_violated: Optional[str] = None
    error_type: Optional[str] = None
    warrant_id: Optional[str] = None
    chain_result: Optional[Any] = None
    authorizer: Optional[Any] = None
    # The chain that was presented, kept on denials as well as allows.
    # check_chain raises for expiry, revocation, an untrusted root or a
    # warrant constraint miss, so those denials have no chain_result. Host-policy
    # denials retain the verified chain and immutable policy commitment.
    # The chain was still presented, and a refusal over presented
    # authority is the decision most worth recording.
    presented_chain: Optional[Any] = None
    # The holder's PoP, kept only when possession was established before the
    # failure. Absent means we could not establish who was asking, which is a
    # different claim and must not be conflated.
    verified_pop: Optional[Any] = None
    # The PoP-view arguments — what the holder actually signed over. Key 7 on a
    # denial receipt must commit to this view, not the original tool_args:
    # allows hash the pop_args view inside check_chain, and MCP/FastAPI pass a
    # different map there, so hashing tool_args would make a genuine denial
    # receipt fail a later check against the wire payload.
    pop_auth_args: Optional[Dict[str, Any]] = None
    approval_metadata: Optional[Dict[str, Any]] = None
    observed: bool = False
    # Stable hex key for an approved call, derived by the core from the request
    # hash and the approvals that authorized it. Same on every retry of the
    # same authorization; pass it downstream to deduplicate the action.
    idempotency_key: Optional[str] = None
    # Set when a consumption store reserved this call's approvals. Commit once
    # the action ran, or release when it certainly did not.
    approval_reservation: Optional[Any] = None

    def raise_if_denied(self) -> None:
        """
        Raise a typed exception matching ``error_type``.

        Raises:
            InsufficientApprovals: Multi-sig threshold not met (retry with approvals)
            ExpiredError: Warrant or approval expired
            ConstraintViolation: Argument violates a warrant constraint
            ToolNotAuthorized: Tool not granted by the warrant
            SignatureInvalid: PoP / signature verification failed
            UntrustedRoot: Root warrant issuer is not in the trusted set
            ToolNotAuthorized: Generic authorization denial fallback
        """
        if self.allowed:
            return

        error_type = self.error_type or "authorization_failed"

        if error_type == "insufficient_approvals":
            meta = self.approval_metadata or {}
            raise InsufficientApprovals(
                required=meta.get("need", 0),
                received=meta.get("got", 0),
                detail=self.denial_reason or "",
            )

        if error_type in ("invalid_approval", "approval_consumed"):
            raise InvalidApproval(self.denial_reason or "Invalid approval")

        if error_type == "approval_required":
            meta = self.approval_metadata or {}
            raise ApprovalGateTriggered(
                tool=self.tool,
                request_hash=str(meta.get("request_hash", "") or ""),
                min_approvals=int(meta.get("min_approvals", 1) or 1),
                message=self.denial_reason,
            )

        if error_type == "revoked":
            raise RevokedError(
                self.warrant_id or "",
                reason=self.denial_reason or "Warrant or issuer is revoked",
            )

        if error_type == "expired":
            raise ExpiredError(self.warrant_id or "unknown")

        if error_type == "tool_not_allowed":
            raise ToolNotAuthorized(tool=self.tool)

        if error_type == "invalid_pop":
            raise SignatureInvalid(self.denial_reason or "Invalid proof-of-possession")

        if error_type == "untrusted_issuer":
            raise UntrustedRoot()

        if error_type == "constraint_violation":
            raise ConstraintViolation(
                field=self.constraint_violated or "unknown",
                reason=self.denial_reason or "Constraint violation",
                value=None,
            )

        # Legacy results without error_type: a field named "tool" used to mean
        # missing capability. Prefer error_type when present.
        if self.constraint_violated:
            if self.constraint_violated == "tool":
                raise ToolNotAuthorized(tool=self.tool)
            raise ConstraintViolation(
                field=self.constraint_violated,
                reason=self.denial_reason or "Constraint violation",
                value=None,
            )

        raise ToolNotAuthorized(tool=self.tool)


# =============================================================================
# Denial Handling (shared across integrations)
# =============================================================================


class DenialPolicy:
    """
    How to handle authorization denials.

    Used by all integrations (CrewAI, AutoGen, OpenAI, etc.) for consistent
    denial handling behavior.

    Attributes:
        RAISE: Raise an exception immediately (fail-fast)
        LOG: Log warning and return a denial result (soft failure)
        SKIP: Log at debug level only (silent skip)
    """

    RAISE = "raise"
    LOG = "log"
    SKIP = "skip"


@dataclass
class DenialResult:
    """
    Result returned when authorization is denied (for LOG/SKIP modes).

    This is a framework-agnostic denial result. Integrations may extend this
    or use it directly.

    DenialResult is falsy (bool(denial) == False) to allow patterns like:
        result = guard.check(...)
        if not result:  # True if denied
            handle_denial(result)

    Attributes:
        tool: Name of the tool that was denied
        reason: Human-readable denial reason
        error_type: Machine-readable error category (e.g., "expired", "constraint_violation")
        error_code: Legacy error code for backward compatibility (defaults to error_type or "DENIAL")
        warrant_id: Warrant ID for audit correlation
    """

    tool: str
    reason: str
    error_type: Optional[str] = None
    error_code: str = "DENIAL"
    warrant_id: Optional[str] = None

    def __bool__(self) -> bool:
        """DenialResult is always falsy (represents a denial)."""
        return False

    @classmethod
    def from_enforcement(cls, result: EnforcementResult) -> "DenialResult":
        """Create DenialResult from EnforcementResult."""
        error_code = result.error_type.upper() if result.error_type else "DENIAL"
        return cls(
            tool=result.tool,
            reason=result.denial_reason or "Authorization denied",
            error_type=result.error_type,
            error_code=error_code,
            warrant_id=result.warrant_id,
        )


def handle_denial(
    result: EnforcementResult,
    policy: str,
    exception_factory: Optional[Callable[[EnforcementResult], Exception]] = None,
) -> Optional[DenialResult]:
    """
    Handle an authorization denial according to the specified policy.

    This is the shared denial handler for all integrations. It provides
    consistent behavior for raise/log/skip modes.

    Args:
        result: The EnforcementResult from enforce_tool_call()
        policy: One of DenialPolicy.RAISE, LOG, or SKIP
        exception_factory: Optional factory to create framework-specific exceptions.
            If not provided, uses result.raise_if_denied() which raises
            ToolNotAuthorized or ConstraintViolation.

    Returns:
        DenialResult for LOG/SKIP modes, None if allowed

    Raises:
        Exception from exception_factory (or default) if policy is RAISE

    Example:
        result = enforce_tool_call("delete", {}, bound_warrant)
        if not result.allowed:
            return handle_denial(result, self._on_denial)
    """
    if result.allowed:
        return None

    if policy == DenialPolicy.RAISE:
        if exception_factory:
            raise exception_factory(result)
        else:
            result.raise_if_denied()

    denial = DenialResult.from_enforcement(result)

    if policy == DenialPolicy.LOG:
        logger.warning(
            f"Authorization denied for '{result.tool}': {result.denial_reason}"
        )
    else:  # SKIP
        logger.debug(
            f"Authorization skipped for '{result.tool}': {result.denial_reason}"
        )

    return denial


# =============================================================================
# Internal Helpers
# =============================================================================


def _constraint_field_from_exception(exc: BaseException) -> Optional[str]:
    """Extract the violated constraint field from a Tenuo exception."""
    field = getattr(exc, "field", None)
    if field:
        return field
    details = getattr(exc, "details", None)
    if isinstance(details, dict):
        field = details.get("field")
        if field:
            return field
    return _extract_violated_field(str(exc))


def _constraint_field_for_authorization_error(exc: BaseException) -> Optional[str]:
    """Preserve the synthetic ``tool`` field for capability-scope denials."""
    if isinstance(exc, ToolNotAuthorized):
        return "tool"
    return _constraint_field_from_exception(exc)


def _enforcement_result_from_chain_error(
    exc: BaseException,
    tool_name: str,
    tool_args: Dict[str, Any],
    warrant_id: Optional[str],
    *,
    constraint_auth_args: Optional[Dict[str, Any]] = None,
    warrant: Optional[Any] = None,
) -> EnforcementResult:
    """Map a Rust/core authorization exception to an ``EnforcementResult``."""
    if isinstance(exc, InvalidApproval):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="invalid_approval",
            warrant_id=warrant_id,
        )
    if isinstance(exc, ApprovalGateTriggered):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="approval_required",
            warrant_id=warrant_id,
            approval_metadata={
                "request_hash": getattr(exc, "request_hash", "") or "",
                "min_approvals": getattr(exc, "min_approvals", 1) or 1,
            },
        )
    if isinstance(exc, ApprovalRequired):
        request = getattr(exc, "request", None)
        request_hash = getattr(request, "request_hash", None) if request is not None else None
        hex_fn = getattr(request_hash, "hex", None)
        if callable(hex_fn):
            request_hash = hex_fn()
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="approval_required",
            warrant_id=warrant_id,
            approval_metadata={
                "request_hash": request_hash or "",
                "min_approvals": getattr(request, "min_approvals", 1) or 1,
            },
        )
    if isinstance(exc, InsufficientApprovals):
        details = getattr(exc, "details", {}) or {}
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="insufficient_approvals",
            warrant_id=warrant_id,
            approval_metadata={
                "got": details.get("received", 0),
                "need": details.get("required", 0),
            },
        )
    if isinstance(exc, ExpiredError):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="expired",
            warrant_id=warrant_id,
        )
    if isinstance(exc, ToolNotAuthorized):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            constraint_violated="tool",
            error_type="tool_not_allowed",
            warrant_id=warrant_id,
        )
    if isinstance(exc, UntrustedRoot):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="untrusted_issuer",
            warrant_id=warrant_id,
        )
    if isinstance(exc, (SignatureInvalid, MissingSignature, SignatureMismatch)):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="invalid_pop",
            warrant_id=warrant_id,
        )
    if isinstance(exc, RevokedError):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            error_type="revoked",
            warrant_id=warrant_id,
        )
    if isinstance(exc, ConstraintViolation):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(exc),
            constraint_violated=_constraint_field_from_exception(exc),
            error_type="constraint_violation",
            warrant_id=warrant_id,
        )

    violated_field = None
    if warrant is not None and constraint_auth_args is not None:
        try:
            _why = warrant.why_denied(tool_name, constraint_auth_args)
            violated_field = getattr(_why, "field", None)
        except Exception:
            violated_field = None
    if violated_field is None:
        violated_field = _constraint_field_from_exception(exc)

    return EnforcementResult(
        allowed=False,
        tool=tool_name,
        arguments=tool_args,
        denial_reason=str(exc) or "Authorization failed",
        constraint_violated=violated_field,
        error_type="authorization_failed",
        warrant_id=warrant_id,
    )


def _log_chain_enforcement_denial(
    tool_name: str,
    exc: BaseException,
    error_type: Optional[str],
) -> None:
    """Log authorization denials from chain/sign paths at the right severity."""
    msg = f"Authorization denied for {tool_name}: {exc}"
    if error_type in ("invalid_pop", "revoked", "untrusted_issuer"):
        logger.warning(msg)
    else:
        logger.debug(msg)


def _reraise_sign_path_approval(exc: BaseException, verify_mode: str) -> None:
    """Sign-path callers collect approvals via ``ApprovalRequired``; do not map it."""
    if verify_mode == "sign" and isinstance(exc, ApprovalRequired):
        raise exc


def _enforcement_result_from_chain_error_with_logging(
    exc: BaseException,
    tool_name: str,
    tool_args: Dict[str, Any],
    warrant_id: Optional[str],
    *,
    constraint_auth_args: Optional[Dict[str, Any]] = None,
    warrant: Optional[Any] = None,
    presented_chain: Optional[Any] = None,
    authorizer: Optional[Any] = None,
    verified_pop: Optional[Any] = None,
    pop_auth_args: Optional[Dict[str, Any]] = None,
) -> EnforcementResult:
    result = _enforcement_result_from_chain_error(
        exc,
        tool_name,
        tool_args,
        warrant_id,
        constraint_auth_args=constraint_auth_args,
        warrant=warrant,
    )
    # Stamped here rather than in the mapper, which has seven return sites.
    # Without these a denial reaches emit_for_enforcement with nothing to build
    # a receipt from, and the stream becomes a contiguous run of allows with
    # every refusal silently missing.
    result.presented_chain = presented_chain
    result.authorizer = authorizer
    result.chain_result = getattr(exc, "_chain_result", None)
    result.verified_pop = verified_pop
    result.pop_auth_args = pop_auth_args
    _log_chain_enforcement_denial(tool_name, exc, result.error_type)
    return result


def _extract_violated_field(reason: Optional[str]) -> Optional[str]:
    """
    Extract the violated constraint field name from a validation reason.

    Args:
        reason: The validation failure reason string

    Returns:
        Field name if extractable, None otherwise

    Examples:
        "Constraint 'path' not satisfied" -> "path"
        "Range exceeded for 'amount'" -> "amount"
    """
    if not reason:
        return None

    # Common patterns from Tenuo error messages
    patterns = [
        r"Constraint '(\w+)' not satisfied",
        r"'(\w+)' constraint violation",
        r"Range exceeded for '(\w+)'",
        r"Pattern mismatch for '(\w+)'",
        r"field '(\w+)'",
    ]

    for pattern in patterns:
        match = re.search(pattern, reason, re.IGNORECASE)
        if match:
            return match.group(1)

    return None


def _get_constraints_dict(bound_warrant: BoundWarrant) -> Dict[str, Any]:
    """
    Extract flattened constraints dict from a BoundWarrant.

    Uses BoundWarrant.constraints_dict() which properly extracts and
    flattens constraints from the warrant's capabilities.

    Args:
        bound_warrant: BoundWarrant instance

    Returns:
        Flattened dictionary of all constraints across tools
    """
    # Use the proper method that handles capabilities correctly
    return bound_warrant.constraints_dict()


def _get_allowed_tools(bound_warrant: BoundWarrant) -> Optional[List[str]]:
    """
    Get list of tools allowed by the warrant (for UX filtering only).

    NOTE: This is used by filter_tools_by_warrant() for UX purposes
    (hiding unauthorized tools from LLM). It is NOT a security boundary.
    The Rust core performs the authoritative tool check in authorize().

    Args:
        bound_warrant: BoundWarrant instance

    Returns:
        List of tool names if restricted, None if all tools allowed.
        Note: Empty list [] means NO tools are allowed (blocks all).
    """
    tools = bound_warrant.tools
    if tools is None:
        return None  # No restriction - all tools allowed
    # Return the list even if empty (empty = block all)
    return list(tools)


# =============================================================================
# Approval Policy Enforcement
# =============================================================================


def _holder_for_request_hash(bound_warrant: Any) -> Any:
    """Subject of the warrant, not the verify-mode dummy signing key."""
    warrant = getattr(bound_warrant, "warrant", None)
    if warrant is not None:
        for attr in ("holder_key", "authorized_holder", "holder"):
            holder = getattr(warrant, attr, None)
            if holder is not None:
                return holder
    return getattr(bound_warrant, "holder_key", None)


def _denial_before_approval(
    warrant: Any, tool_name: str, constraint_args: Dict[str, Any],
) -> Optional[Tuple[str, str, Optional[str]]]:
    """Return ``(error_type, reason, argument)`` when the warrant does not grant
    this call, else ``None``.

    Runs before an approval gate collects approvals, so a call the warrant
    forbids (wrong payee, amount over the limit, tool not granted) is denied
    without being put in front of an approver. Deny-only: ``None`` does not
    allow anything; the authorizer still decides.

    This checks capability scope, not issuer trust, expiry, revocation, or PoP.
    Passing preflight is not proof that a request is otherwise authorized.
    """
    req = warrant.approval_requirement(tool_name, constraint_args)
    if req.status != "denied":
        return None
    reason = str(req.reason or req.message or f"warrant does not grant '{tool_name}'")
    error_type = "tool_not_allowed" if req.code == "tool-not-authorized" else "constraint_violation"
    # The core reports "<argument>: <why>" and may leave .argument unset.
    argument = req.argument or (reason.split(":", 1)[0] if error_type == "constraint_violation" and ": " in reason else None)
    return error_type, reason, argument


def _observed_approval_gate(
    tool_name: str,
    tool_args: Dict[str, Any],
    warrant_id: Optional[str],
    threshold: int,
    approvals: Optional[List[Any]],
    presented_chain: List[Any],
    pop_auth_args: Dict[str, Any],
    constraint_auth_args: Dict[str, Any],
    authorizer: Optional[Any],
    *,
    warrant: Any,
    bound_warrant: Any,
    verify_mode: str,
    precomputed_signature: Optional[Any],
) -> Optional[EnforcementResult]:
    """In observe mode, record would-require-approval instead of prompting.

    Mirrors Rust ``WouldRequireApproval``: no handler is called and nothing
    blocks. Chain and PoP are still verified, so an integrity failure is
    reported instead of the missing approval. Approvals already presented with
    the call are verified normally, so ``None`` is returned for them and in
    enforce mode.
    """
    from .config import should_block_violation

    if approvals or should_block_violation():
        return None
    if verify_mode == "sign":
        import time as _time

        pop = bytes(warrant.sign(bound_warrant._key, tool_name, pop_auth_args, int(_time.time())))
    else:
        pop = bytes(precomputed_signature or b"")
    integrity_error = _approval_gate_integrity_error(
        authorizer, presented_chain, tool_name, pop_auth_args, constraint_auth_args, pop,
    )
    if integrity_error is not None:
        return _enforcement_result_from_chain_error_with_logging(
            integrity_error,
            tool_name,
            tool_args,
            warrant_id,
            constraint_auth_args=constraint_auth_args,
            warrant=warrant,
            presented_chain=presented_chain,
            authorizer=authorizer,
            pop_auth_args=pop_auth_args,
            verified_pop=pop,
        )
    return EnforcementResult(
        allowed=False,
        tool=tool_name,
        arguments=tool_args,
        denial_reason=f"approval required for '{tool_name}' ({threshold} approval(s))",
        error_type="approval_required",
        warrant_id=warrant_id,
        presented_chain=presented_chain,
        pop_auth_args=pop_auth_args,
        authorizer=authorizer,
        approval_metadata={"min_approvals": threshold},
        verified_pop=pop,
    )


def _sign_path_trusted_roots(trusted_roots: Optional[List[Any]], bound_warrant: Any) -> Optional[List[Any]]:
    """Trusted roots for the sign path: explicit, then bind-time, then configured, then the runtime's.

    Returns ``None`` when none is configured; callers fail closed.
    """
    if trusted_roots is not None:
        return trusted_roots
    bound_roots = getattr(bound_warrant, "_trusted_roots", None)
    if bound_roots is not None:
        return bound_roots
    from .config import resolve_trusted_roots

    roots = resolve_trusted_roots(None)
    if roots is None:
        from .runtime import get_runtime

        runtime = get_runtime()
        if runtime is not None:
            roots = list(runtime.trusted_roots)
    return roots


def _chain_validity_error(full_chain: List[Any], authorizer: Any) -> Optional[BaseException]:
    """Return the error when the chain is expired, revoked or untrusted, else ``None``.

    Deny-only and used before an approval gate asks anyone: ``None`` allows
    nothing, and the full authorization, including PoP, still runs. Expiry is
    checked exactly, as authorization does; ``Authorizer.verify_chain`` alone
    would allow its clock tolerance. Trust and revocation use ``authorizer``
    as the caller configured it; without one only expiry is checked.
    """
    for warrant in full_chain:
        if warrant.is_expired():
            return ExpiredError(str(warrant.id))
    if authorizer is None:
        return None
    try:
        authorizer.verify_chain(list(full_chain))
    except TenuoError as exc:
        return exc
    return None


def _preflight_authorizer(
    *, verify_mode: str, authorizer: Any, trusted_roots: Optional[List[Any]], bound_warrant: Any,
) -> Any:
    """The authorizer ``enforce_tool_call`` will authorize with: same roots, runtime revocation applied.

    ``None`` when the sign path has no trusted roots (it then fails closed).
    """
    if verify_mode == "verify":
        auth = authorizer
    else:
        roots = _sign_path_trusted_roots(trusted_roots, bound_warrant)
        if roots is None:
            return None
        from tenuo_core import Authorizer

        auth = Authorizer(trusted_roots=roots)
    if auth is not None:
        from .runtime import apply_runtime_revocation

        apply_runtime_revocation(auth)
    return auth


def _refusal_before_approval(
    warrant: Any, tool_name: str, constraint_args: Dict[str, Any], *, chain: List[Any], authorizer: Any,
) -> "Optional[BaseException | Tuple[str, str, Optional[str]]]":
    """Why a gated call is refused before anyone is asked to approve it, else ``None``.

    The sync and async in-process enforcement paths call this before collecting
    approvals. Temporal performs the equivalent (and stronger PoP) preflight in
    its activity interceptor. Checked in the order authorization checks them:
    an expired, revoked or untrusted chain (returned as the exception), then a
    call the warrant does not grant (returned as ``(error_type, reason,
    argument)``). Deny-only: ``None`` allows nothing.
    """
    invalid = _chain_validity_error(chain, authorizer)
    if invalid is not None:
        return invalid
    return _denial_before_approval(warrant, tool_name, constraint_args)


def _approval_gate_integrity_error(
    authorizer: Any,
    chain: List[Any],
    tool_name: str,
    pop_args: Dict[str, Any],
    constraint_args: Dict[str, Any],
    signature: bytes,
) -> Optional[BaseException]:
    """Verify chain and PoP before observing a missing approval.

    Reaching an approval exception is the expected outcome: it proves the
    integrity checks that precede the gate succeeded. Any other exception is
    the real denial that observe mode should report.
    """
    try:
        if pop_args != constraint_args and hasattr(authorizer, "check_chain_with_pop_args"):
            authorizer.check_chain_with_pop_args(
                chain,
                tool_name,
                pop_args,
                constraint_args,
                signature=signature,
                approvals=[],
            )
        else:
            authorizer.check_chain(
                chain,
                tool_name,
                constraint_args,
                signature=signature,
                approvals=[],
            )
    except (ApprovalGateTriggered, ApprovalRequired, InsufficientApprovals):
        return None
    except Exception as exc:
        return exc
    return None

def _collect_approvals_for_approval_gate(
    tool_name: str,
    tool_args: Dict[str, Any],
    bound_warrant: BoundWarrant,
    trusted_approvers: List[Any],
    threshold: int,
    handler: "Optional[ApprovalHandler]",
    approvals: Optional[List[Any]],
) -> List[Any]:
    """Collect and verify approvals for an approval-gate-triggered tool call.

    This function always creates an ApprovalRequest — the gate always fires —
    and **returns** the verified ``SignedApproval`` objects so the caller can forward
    them to ``validate(approvals=...)`` to satisfy the Rust approval gate check atomically
    with PoP verification.

    Raises:
        ApprovalRequired: If no approvals or handler.
        ApprovalDenied: If handler denies.
        ApprovalVerificationError: If Rust core rejects the approvals.
    """
    from tenuo_core import (
        py_compute_request_hash as _compute_hash,
    )
    from tenuo_core import (
        verify_approvals as _verify_approvals,
    )

    from .approval import (
        ApprovalRequest,
        ApprovalRequired,
        ApprovalVerificationError,
    )

    holder_key = _holder_for_request_hash(bound_warrant)
    warrant_id = getattr(bound_warrant, "id", None) or ""
    request_hash = _compute_hash(warrant_id, tool_name, tool_args, holder_key)
    request = ApprovalRequest.for_warrant_gate(
        tool_name,
        tool_args,
        bound_warrant.warrant,
        request_hash,
        holder_key=holder_key,
    )

    collected: List[Any] = []

    if approvals:
        collected = list(approvals)
    elif handler is not None:
        result = handler(request)

        if inspect.isawaitable(result):
            coro = cast("Any", result)
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None

            if loop and loop.is_running():
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(asyncio.run, coro).result()
            else:
                result = asyncio.run(coro)

        collected = result if isinstance(result, list) else [result]
    else:
        raise ApprovalRequired(request)

    if not collected:
        raise ApprovalRequired(request)

    from tenuo.exceptions import ApprovalExpired, InvalidApproval

    try:
        _verify_approvals(request_hash, collected, trusted_approvers, threshold)
    except InsufficientApprovals:
        # Re-raise directly so the enforcement layer can surface it as a
        # distinct "insufficient_approvals" signal rather than collapsing it
        # into the generic ApprovalVerificationError bucket.
        raise
    except (ApprovalExpired, InvalidApproval):
        # Preserve typed approval failures for integration-specific handlers.
        raise
    except Exception as e:
        raise ApprovalVerificationError(request, reason=str(e)) from e

    return collected


async def _collect_approvals_for_approval_gate_async(
    tool_name: str,
    tool_args: Dict[str, Any],
    bound_warrant: BoundWarrant,
    trusted_approvers: List[Any],
    threshold: int,
    handler: "Optional[ApprovalHandler]",
    approvals: Optional[List[Any]],
) -> List[Any]:
    """Async variant of :func:`_collect_approvals_for_approval_gate`.

    Awaits async approval handlers natively instead of bridging through
    ``ThreadPoolExecutor`` / ``asyncio.run``.  Use from any
    ``async def`` enforcement path (e.g. ``enforce_tool_call_async``).
    """
    from tenuo_core import (
        py_compute_request_hash as _compute_hash,
    )
    from tenuo_core import (
        verify_approvals as _verify_approvals,
    )

    from .approval import (
        ApprovalRequest,
        ApprovalRequired,
        ApprovalVerificationError,
    )

    holder_key = _holder_for_request_hash(bound_warrant)
    warrant_id = getattr(bound_warrant, "id", None) or ""
    request_hash = _compute_hash(warrant_id, tool_name, tool_args, holder_key)
    request = ApprovalRequest.for_warrant_gate(
        tool_name,
        tool_args,
        bound_warrant.warrant,
        request_hash,
        holder_key=holder_key,
    )

    collected: List[Any] = []

    if approvals:
        collected = list(approvals)
    elif handler is not None:
        result = handler(request)
        if inspect.isawaitable(result):
            result = await result
        collected = result if isinstance(result, list) else [result]
    else:
        raise ApprovalRequired(request)

    if not collected:
        raise ApprovalRequired(request)

    from tenuo.exceptions import ApprovalExpired, InvalidApproval

    try:
        _verify_approvals(request_hash, collected, trusted_approvers, threshold)
    except InsufficientApprovals:
        raise
    except (ApprovalExpired, InvalidApproval):
        raise
    except Exception as e:
        raise ApprovalVerificationError(request, reason=str(e)) from e

    return collected


# =============================================================================
# Main Enforcement Function
# =============================================================================

try:
    from typing import Literal
except ImportError:
    from typing_extensions import Literal  # type: ignore


def _resolve_presented_parents(
    warrant_chain: Optional[List[Any]],
    *,
    verify_mode: Literal["sign", "verify"] = "sign",
) -> List[Any]:
    """Use an explicit chain, otherwise the parents installed by session_scope.

    Verify mode never inherits the ambient holder chain — a server checking a
    client leaf must not pick up the process Runtime's parents.
    """
    if warrant_chain is not None:
        return list(warrant_chain)
    if verify_mode == "verify":
        return []
    try:
        from .decorators import chain_scope
    except Exception:  # pragma: no cover
        return []
    parents = chain_scope()
    return list(parents) if parents else []


def _allowed_result(
    tool_name: str,
    tool_args: Dict[str, Any],
    warrant_id: Optional[str],
    chain_result: Any,
    authorizer: Any,
    *,
    consumption_store: Optional[Any],
    presented_chain: List[Any],
    pop_auth_args: Dict[str, Any],
    verified_pop: Any,
) -> EnforcementResult:
    """Result for a call the core authorized, after at-most-once approval use.

    Verification is stateless, so a holder rewound to before an approved call
    (restored checkpoint, fork, retried worker) passes again under a fresh PoP.
    The consumption store, when enabled, is what refuses the second use.
    """
    raw_key = getattr(chain_result, "idempotency_key", None)
    idempotency_key = bytes(raw_key).hex() if raw_key is not None else None

    # False: a preflight check (e.g. an MCP client before sending) that must
    # not consume; the final enforcement point does.
    store = consumption_store
    if store is None:
        from .consumption import get_default_consumption_store

        store = get_default_consumption_store()
    reservation = None
    if store is not None and store is not False:
        reservation, denial = store.reserve(chain_result, idempotency_key)
        if denial is not None:
            state = denial.state
            return EnforcementResult(
                allowed=False,
                tool=tool_name,
                arguments=tool_args,
                denial_reason=(
                    "approval already used"
                    if state == "consumed"
                    else "approval already in use (in flight)"
                ),
                error_type="approval_consumed",
                warrant_id=warrant_id,
                presented_chain=presented_chain,
                pop_auth_args=pop_auth_args,
                authorizer=authorizer,
                verified_pop=verified_pop,
                approval_metadata={"state": state},
                # The key the first use stored, so a retry after a crash can
                # look the action up downstream even if fewer approvals
                # verified this time.
                idempotency_key=denial.idempotency_key,
            )

    return EnforcementResult(
        allowed=True,
        tool=tool_name,
        arguments=tool_args,
        warrant_id=warrant_id,
        chain_result=chain_result,
        authorizer=authorizer,
        idempotency_key=idempotency_key,
        approval_reservation=reservation,
    )


def _enforce_tool_call_impl(
    tool_name: str,
    tool_args: Dict[str, Any],
    bound_warrant: BoundWarrant,
    *,
    pop_args: Optional[Dict[str, Any]] = None,
    constraint_args: Optional[Dict[str, Any]] = None,
    allowed_tools: Optional[List[str]] = None,
    schemas: Optional[Dict[str, ToolSchema]] = None,
    require_constraints: bool = False,
    verify_mode: Literal["sign", "verify"] = "sign",
    precomputed_signature: Optional[bytes] = None,
    authorizer: Optional[Any] = None,
    warrant_chain: Optional[List[Any]] = None,
    trusted_roots: Optional[List[Any]] = None,
    approval_handler: Optional[ApprovalHandler] = None,
    approvals: Optional[List[Any]] = None,
    nonce_store: Optional[Any] = None,
    consumption_store: Optional[Any] = None,
    verify_replay: bool = False,
    replay_admissions: Optional[Any] = None,
) -> EnforcementResult:
    """
    Core enforcement logic for tool authorization.

    This is the shared implementation used by all Tenuo integrations.
    It performs:
    1. Tool allowlist checking
    2. Critical tool constraint requirements
    3. PoP-authenticated authorization

    Args:
        tool_name: Name of the tool being called
        tool_args: Arguments passed to the tool (legacy single-view path).
        pop_args: Optional raw/wire args for PoP/authentication checks.
            When omitted, ``tool_args`` is used.
        constraint_args: Optional extracted args for warrant constraint matching.
            When omitted, ``tool_args`` is used.
        bound_warrant: BoundWarrant instance (warrant + signing key).
            Must be created via warrant.bind(signing_key).
        allowed_tools: Optional explicit allowlist that overrides warrant.tools.
            Use for scoped_task or per-request tool restrictions.
        schemas: Tool risk schemas for critical tool detection.
            Defaults to TOOL_SCHEMAS (standard tools).
            Tools not in schemas are treated as risk_level="standard".
        require_constraints: If True, require at least one constraint for
            tools marked with require_at_least_one in their schema.
            Default False (only enforces critical tool constraints).
        verify_mode: "sign" (default) to generate PoP signature locally (Local PEP),
            or "verify" to validate a pre-computed signature (Remote PEP/FastAPI).
        precomputed_signature: Required if verify_mode="verify". The PoP signature
            provided by the client.
        authorizer: Required when verify_mode="verify". Authorizer instance for
            full chain verification using Authorizer.check_chain(), which performs
            issuer trust, chain linkage, revocation, clearance, capabilities,
            constraints, and PoP verification in one atomic call.
        warrant_chain: Optional list of parent warrants (root-first, excluding the
            leaf) to pass alongside the leaf warrant to check_chain().  Used when
            a multi-hop delegation chain was received (e.g. via WarrantStack
            transport) and full cryptographic chain verification is required.
        trusted_roots: Explicit list of trusted issuer public keys (tenuo_core.PublicKey).
            When provided, enforce_tool_call builds an Authorizer(trusted_roots=...)
            and verifies the warrant issuer against those roots via
            Authorizer.authorize_one() after signing PoP locally.
            When NOT provided, roots are resolved from the BoundWarrant's bind-time
            roots, then tenuo.configure(), then the active Runtime; exhausting all
            of those raises ConfigurationError rather than accepting a self-signed
            warrant.
        approval_handler: When a warrant **approval gate** fires, invoked to obtain
            ``SignedApproval`` objects (e.g. ``cli_prompt``, ``auto_approve``), unless
            ``approvals`` are provided.
        approvals: Pre-obtained ``SignedApproval`` objects for gate-satisfied calls
            (out-of-band / control plane). Checked before ``approval_handler``.
        nonce_store: Optional :class:`~tenuo.nonce.NonceStore` rejecting exact
            PoP replays. Defaults to the process-wide store, if enabled. On
            the verify path it is consulted only when ``verify_replay`` is set.
        consumption_store: Optional
            :class:`~tenuo.consumption.ApprovalConsumptionStore`. An approval
            it has seen is denied with ``error_type="approval_consumed"``, even
            under a fresh PoP. Defaults to the process-wide store, if enabled.
            Pass ``False`` for a preflight check that is not the final
            enforcement point (e.g. a client before sending to a server that
            enforces), so the approval is not consumed twice.

    Returns:
        EnforcementResult with allowed status and denial details.

    Raises:
        ConfigurationError: If bound_warrant is not a BoundWarrant instance.
        ApprovalRequired: If an approval gate requires approval but none are provided.
        ApprovalDenied: If the handler denies the request.
        ApprovalVerificationError: If the SignedApproval fails cryptographic
            verification (invalid signature, hash mismatch, untrusted key, expired).

    Example:
        from tenuo import Warrant, SigningKey
        from tenuo._enforcement import enforce_tool_call

        key = SigningKey.generate()
        warrant = Warrant.issue(
            key, capabilities={"search": {}}, ttl_seconds=3600,
            holder=key.public_key,
        )
        bound = warrant.bind(key)

        result = enforce_tool_call(
            tool_name="search",
            tool_args={"query": "AI papers"},
            bound_warrant=bound,
        )

        if result.allowed:
            # Proceed with tool execution
            pass
        else:
            print(f"Denied: {result.denial_reason}")
    """
    # Validate input type
    if not isinstance(bound_warrant, BoundWarrant):
        raise ConfigurationError(
            f"Expected BoundWarrant, got {type(bound_warrant).__name__}. "
            "Use warrant.bind(signing_key) to create a BoundWarrant."
        )

    if verify_mode == "verify":
        if precomputed_signature is None:
            raise ConfigurationError("precomputed_signature is required when verify_mode='verify'")
        if authorizer is None:
            raise ConfigurationError("authorizer is required when verify_mode='verify'")

    # Capture warrant_id for audit correlation (available on all results)
    warrant_id = getattr(bound_warrant, "id", None)

    schemas = schemas or TOOL_SCHEMAS
    schema = schemas.get(tool_name)

    # =========================================================================
    # PYTHON-LEVEL POLICY CHECKS (before Rust core)
    # These are application-level policies, not cryptographic enforcement.
    # =========================================================================

    # 1. Application-level tool allowlist (scoped_task, per-request restrictions)
    #    This RESTRICTS beyond what the warrant allows - it's not a security boundary,
    #    just UX/policy (e.g., "this task can only use search, not delete").
    #    The Rust core will still verify the tool is in the warrant.
    if allowed_tools is not None and tool_name not in allowed_tools:
        logger.debug(f"Tool '{tool_name}' not in application allowed_tools: {allowed_tools}")
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=f"Tool '{tool_name}' not in allowed list for this operation",
            error_type="tool_not_allowed",
            warrant_id=warrant_id,
        )

    # Skip policy checks for tools not in the warrant — the Rust core will
    # reject them authoritatively, and checking constraints for a tool the
    # warrant doesn't even grant produces confusing errors.
    warrant_tools = _get_allowed_tools(bound_warrant)
    _tool_in_warrant = warrant_tools is None or tool_name in warrant_tools

    # 2. Critical tool policy - require relevant constraints for high-risk tools
    #    This is a Python-side policy decision based on ToolSchema.
    #    The Rust core enforces the actual constraints; this just ensures they exist.
    if _tool_in_warrant and schema and schema.risk_level == "critical":
        constraints = _get_constraints_dict(bound_warrant)
        has_relevant = any(c in constraints for c in schema.recommended_constraints)

        if not has_relevant:
            logger.warning(
                f"Critical tool '{tool_name}' invoked without relevant constraints. "
                f"Has: {list(constraints.keys())}, Needs one of: {schema.recommended_constraints}"
            )
            return EnforcementResult(
                allowed=False,
                tool=tool_name,
                arguments=tool_args,
                denial_reason=(
                    f"Critical tool '{tool_name}' requires at least one of: "
                    f"{schema.recommended_constraints}"
                ),
                constraint_violated="missing_constraints",
                error_type="policy_violation",
                warrant_id=warrant_id,
            )

    # 3. Optional strict mode - require constraints for require_at_least_one tools
    if _tool_in_warrant and require_constraints and schema and schema.require_at_least_one:
        constraints = _get_constraints_dict(bound_warrant)
        if not constraints:
            return EnforcementResult(
                allowed=False,
                tool=tool_name,
                arguments=tool_args,
                denial_reason=f"Tool '{tool_name}' requires at least one constraint",
                constraint_violated="missing_constraints",
                error_type="policy_violation",
                warrant_id=warrant_id,
            )

    # =========================================================================
    # RUST CORE AUTHORIZATION (cryptographic enforcement)
    # All security-critical checks happen here:
    # - Warrant expiration
    # - Tool in warrant (including wildcard *)
    # - Proof-of-Possession signature
    # - Constraint satisfaction
    # - Approval gate satisfaction (when gate fires + approvals provided)
    # =========================================================================
    # Receipt context for the denial paths. Initialized before the try so
    # every except arm — including ones reached before the sign/verify branch
    # runs — can stamp the chain that was presented, and so a failure during
    # PoP signing cannot leave `_auth` unbound in the handler reporting it.
    warrant_chain = _resolve_presented_parents(warrant_chain, verify_mode=verify_mode)
    _presented_chain = list(warrant_chain) + [bound_warrant.warrant]
    _pop = None
    _auth = None
    _preflight_auth = None
    # Overwritten with the stripped PoP view once derived; the fallback keeps
    # except arms reached before that point from seeing an unbound local.
    _pop_auth_args = tool_args
    try:
        # =================================================================
        # APPROVAL GATE EVALUATION (before validate — gates fire in Rust's
        # authorize_one without approvals, causing ApprovalRequired)
        # Must run here so we can collect+verify approvals BEFORE calling
        # validate(), then pass them so Rust satisfies the gate atomically
        # with the PoP check.
        # =================================================================
        from tenuo_core import evaluate_approval_gates as _evaluate_approval_gates
        from ._pop_canonicalize import constraint_view

        _warrant_obj = bound_warrant.warrant
        # Transport approvals (MCP _approvals, headers) are only consumed when
        # this call's gate fires. Otherwise they must not reach Rust validate().
        _gate_approvals: Optional[List[Any]] = None
        _raw_pop_args = pop_args if pop_args is not None else tool_args
        _raw_constraint_args = (
            constraint_args if constraint_args is not None else tool_args
        )
        # The proof covers the argument map the caller passed, including None.
        # Signed optional fields retain every supplied value for Rust to check.
        _pop_auth_args = _raw_pop_args
        _constraint_auth_args = constraint_view(
            _raw_constraint_args, tool_name, _presented_chain
        )

        if _evaluate_approval_gates(_warrant_obj, tool_name, _pop_auth_args):
            # Refuse, before asking anyone, a call authorization would refuse anyway.
            _preflight_auth = _preflight_authorizer(
                verify_mode=verify_mode,
                authorizer=authorizer,
                trusted_roots=trusted_roots,
                bound_warrant=bound_warrant,
            )
            _refusal = _refusal_before_approval(
                _warrant_obj,
                tool_name,
                _constraint_auth_args,
                chain=_presented_chain,
                authorizer=_preflight_auth,
            )
            if isinstance(_refusal, BaseException):
                return _enforcement_result_from_chain_error_with_logging(
                    _refusal,
                    tool_name,
                    tool_args,
                    warrant_id,
                    constraint_auth_args=_constraint_auth_args,
                    warrant=_warrant_obj,
                    presented_chain=_presented_chain,
                    authorizer=_preflight_auth,
                    pop_auth_args=_pop_auth_args,
                )
            if _refusal is not None:
                _err, _reason, _arg = _refusal
                return EnforcementResult(
                    allowed=False,
                    tool=tool_name,
                    arguments=tool_args,
                    denial_reason=_reason,
                    constraint_violated=_arg,
                    error_type=_err,
                    warrant_id=warrant_id,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=_preflight_auth,
                )

            _gate_approvers = _warrant_obj.required_approvers()
            _gate_threshold = _warrant_obj.approval_threshold()

            if not _gate_approvers:
                return EnforcementResult(
                    allowed=False,
                    tool=tool_name,
                    arguments=tool_args,
                    denial_reason=(
                        f"Approval gate triggered for '{tool_name}' but warrant has "
                        "no required_approvers configured"
                    ),
                    error_type="approval_gate_misconfigured",
                    warrant_id=warrant_id,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=_preflight_auth,
                )

            # Collect and verify approvals — raises if missing or invalid.
            # Returns verified SignedApproval objects to pass to validate().
            _would_require = _observed_approval_gate(
                tool_name, tool_args, warrant_id, _gate_threshold, approvals,
                _presented_chain, _pop_auth_args, _constraint_auth_args,
                _preflight_auth,
                warrant=_warrant_obj,
                bound_warrant=bound_warrant,
                verify_mode=verify_mode,
                precomputed_signature=precomputed_signature,
            )
            if _would_require is not None:
                return _would_require

            _gate_approvals = _collect_approvals_for_approval_gate(
                tool_name, _pop_auth_args, bound_warrant,
                _gate_approvers, _gate_threshold,
                approval_handler, approvals,
            )

        if verify_mode == "sign":
            # ─────────────────────────────────────────────────────────────────
            # Resolve trusted_roots:
            #   1. Explicit parameter passed to this call
            #   2. BoundWarrant's own configured roots (set at bind time)
            #   3. Global tenuo.configure(trusted_roots=[...]) fallback
            #   4. Fail-closed — raise ConfigurationError
            # ─────────────────────────────────────────────────────────────────
            if trusted_roots is None:
                trusted_roots = _sign_path_trusted_roots(None, bound_warrant)
                if trusted_roots is None:
                    raise ConfigurationError(
                        "enforce_tool_call requires trusted_roots in the sign path. "
                        "Pass trusted_roots=[issuer_public_key] to enforce_tool_call, "
                        "set BoundWarrant(warrant, key, trusted_roots=[...]) at bind time, "
                        "or call tenuo.configure(trusted_roots=[...]) at application startup. "
                        "Accepting self-signed warrants is not permitted (fail-closed). "
                        "See tenuo_core.Authorizer for details."
                    )

            # ─────────────────────────────────────────────────────────────────
            # VERIFIED SIGN PATH — sign PoP locally, then verify issuer
            # trust via Authorizer(trusted_roots).authorize_one().
            # The warrant issuer must be one of the explicitly trusted roots.
            # ─────────────────────────────────────────────────────────────────
            import time as _time
            from tenuo_core import Authorizer as _Authorizer

            try:
                _warrant = bound_warrant.warrant
                _key = bound_warrant._key
                if _pop is None:
                    _pop = bytes(
                        _warrant.sign(_key, tool_name, _pop_auth_args, int(_time.time()))
                    )
                _auth = _Authorizer(trusted_roots=trusted_roots)
                from .runtime import apply_runtime_revocation
                apply_runtime_revocation(_auth)
                use_split_view = (
                    pop_args is not None
                    or constraint_args is not None
                    or _pop_auth_args != _constraint_auth_args
                )
                if warrant_chain:
                    full_chain = list(warrant_chain) + [_warrant]
                    if use_split_view:
                        _chain_result = _auth.check_chain_with_pop_args(
                            full_chain,
                            tool_name,
                            _pop_auth_args,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                            host_policy_args=_raw_constraint_args,
                        )
                    else:
                        _chain_result = _auth.check_chain(
                            full_chain,
                            tool_name,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                        )
                else:
                    if use_split_view:
                        _chain_result = _auth.authorize_one_with_pop_args(
                            _warrant,
                            tool_name,
                            _pop_auth_args,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                            host_policy_args=_raw_constraint_args,
                        )
                    else:
                        _chain_result = _auth.authorize_one(
                            _warrant,
                            tool_name,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                        )
                # ── Replay prevention ────────────────────────────────────────
                # Resolve nonce_store: explicit param > module-level default.
                # Ed25519 PoP is deterministic, so an exact replay of the same
                # (key, tool, args, timestamp) triple produces the same bytes.
                # The nonce store rejects exact replays within the TTL window.
                _ns = nonce_store
                if _ns is None:
                    from .nonce import get_default_nonce_store as _get_ns
                    _ns = _get_ns()
                from .nonce import _admit_verified_pop
                if _ns is not None and not _admit_verified_pop(_ns, _pop, _auth):
                    return EnforcementResult(
                        allowed=False,
                        tool=tool_name,
                        arguments=tool_args,
                        denial_reason="PoP replay detected — this exact authorization token was already consumed.",
                        error_type="invalid_pop",
                        warrant_id=warrant_id,
                        presented_chain=_presented_chain,
                        pop_auth_args=_pop_auth_args,
                        authorizer=_auth,
                    )
            except Exception as _exc:
                _reraise_sign_path_approval(_exc, verify_mode)
                return _enforcement_result_from_chain_error_with_logging(
                    _exc,
                    tool_name,
                    tool_args,
                    warrant_id,
                    constraint_auth_args=_constraint_auth_args,
                    warrant=_warrant,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=_auth,
                    verified_pop=_pop,
                )
        else:
            # verify_mode == "verify"
            # Full chain verification: issuer trust, chain linkage, revocation,
            # clearance, capabilities, constraints, and PoP — all in one call.
            # Defense in depth: re-check authorizer even though validated above
            if authorizer is None:
                raise ConfigurationError("authorizer required for verify_mode='verify'")
            from .runtime import apply_runtime_revocation
            apply_runtime_revocation(authorizer)
            try:
                # Build the full chain: [root, ..., parents, leaf]
                # warrant_chain contains parent warrants in root-first order.
                full_chain = list(warrant_chain or []) + [bound_warrant.warrant]

                # Pre-check expiry so we don't conflate trust failures with
                # expired warrants inside the except handler.
                if bound_warrant.warrant.is_expired():
                    return EnforcementResult(
                        allowed=False,
                        tool=tool_name,
                        arguments=tool_args,
                        denial_reason="Warrant has expired",
                        constraint_violated=None,
                        error_type="expired",
                        warrant_id=warrant_id,
                        presented_chain=_presented_chain,
                        pop_auth_args=_pop_auth_args,
                        authorizer=authorizer,
                    )

                use_split_view = (
                    pop_args is not None
                    or constraint_args is not None
                    or _pop_auth_args != _constraint_auth_args
                )
                if warrant_chain or hasattr(authorizer, "check_chain"):
                    if use_split_view and hasattr(authorizer, "check_chain_with_pop_args"):
                        _chain_result = authorizer.check_chain_with_pop_args(
                            full_chain,
                            tool_name,
                            _pop_auth_args,
                            _constraint_auth_args,
                            signature=precomputed_signature,
                            approvals=_gate_approvals or [],
                            host_policy_args=_raw_constraint_args,
                        )
                    else:
                        _chain_result = authorizer.check_chain(
                            full_chain,
                            tool_name,
                            _constraint_auth_args,
                            signature=precomputed_signature,
                            approvals=_gate_approvals or [],
                        )
                elif use_split_view and hasattr(authorizer, "authorize_one_with_pop_args"):
                    _chain_result = authorizer.authorize_one_with_pop_args(
                        bound_warrant.warrant,
                        tool_name,
                        _pop_auth_args,
                        _constraint_auth_args,
                        signature=precomputed_signature,
                        approvals=_gate_approvals or [],
                        host_policy_args=_raw_constraint_args,
                    )
                else:
                    _chain_result = authorizer.authorize_one(
                        bound_warrant.warrant,
                        tool_name,
                        _constraint_auth_args,
                        signature=precomputed_signature,
                        approvals=_gate_approvals or [],
                    )
            except Exception as chain_err:
                return _enforcement_result_from_chain_error_with_logging(
                    chain_err,
                    tool_name,
                    tool_args,
                    warrant_id,
                    constraint_auth_args=_constraint_auth_args,
                    warrant=bound_warrant.warrant,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=authorizer,
                    verified_pop=precomputed_signature,
                )

        allowed = _allowed_result(
            tool_name,
            tool_args,
            warrant_id,
            _chain_result,
            _auth if verify_mode == "sign" else authorizer,
            consumption_store=consumption_store,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            verified_pop=_pop if verify_mode == "sign" else precomputed_signature,
        )
        if not allowed.allowed:
            return allowed

        # Reserve approvals before admitting the nonce. An approval-backend
        # failure must not consume the presented PoP. If nonce
        # admission fails, release only this attempt's approval reservation.
        admission_complete = False
        try:
            if verify_mode == "verify" and verify_replay and precomputed_signature is not None:
                _ns = nonce_store
                if _ns is None:
                    from .nonce import get_default_nonce_store as _get_ns
                    _ns = _get_ns()
                from .nonce import _admit_verified_pop
                admitted = True
                if _ns is not None:
                    admitted = (
                        replay_admissions.admit(_ns, precomputed_signature, authorizer)
                        if replay_admissions is not None
                        else _admit_verified_pop(_ns, precomputed_signature, authorizer)
                    )
                if not admitted:
                    return EnforcementResult(
                        allowed=False,
                        tool=tool_name,
                        arguments=tool_args,
                        denial_reason="PoP replay detected — this exact authorization token was already consumed.",
                        error_type="invalid_pop",
                        warrant_id=warrant_id,
                        presented_chain=_presented_chain,
                        pop_auth_args=_pop_auth_args,
                        authorizer=authorizer,
                        verified_pop=precomputed_signature,
                    )

            admission_complete = True
        finally:
            if not admission_complete:
                if allowed.approval_reservation is not None:
                    try:
                        allowed.approval_reservation.release()
                    except Exception:
                        logger.exception("Failed to release approvals after inbound nonce denial")
                _clear_idempotency_key()

        logger.info(
            f"Tool authorized: {tool_name}",
            extra={"tool": tool_name, "warrant_id": bound_warrant.id, "args_keys": list(tool_args.keys())},
        )
        return allowed

    except InsufficientApprovals as e:
        # Multi-sig threshold not met — structurally different from a scope
        # denial.  Preserve got/need so integrations emit the correct signal.
        logger.debug(f"Insufficient approvals for {tool_name}: {e}")
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(e),
            error_type="insufficient_approvals",
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
            approval_metadata={
                "got": e.details.get("received", 0) if hasattr(e, "details") else 0,
                "need": e.details.get("required", 0) if hasattr(e, "details") else 0,
            },
        )
    except (InvalidApproval, ApprovalExpired) as e:
        from .config import should_block_violation

        if should_block_violation():
            raise
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(e),
            error_type="approval_verification_failed",
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=_preflight_auth or authorizer or _auth,
            verified_pop=_pop,
        )
    except ApprovalGateTriggered:
        raise
    except ApprovalRequired as e:
        if verify_mode == "sign":
            raise
        mapped = _enforcement_result_from_chain_error(
            e, tool_name, tool_args, warrant_id
        )
        mapped.presented_chain = _presented_chain
        mapped.pop_auth_args = _pop_auth_args
        mapped.authorizer = authorizer if authorizer is not None else _auth
        return mapped
    except (ConstraintViolation, ExpiredError, ToolNotAuthorized) as e:
        # Known authorization failures - expected behavior
        logger.debug(f"Authorization denied for {tool_name}: {e}")

        # Map exceptions to error types (use isinstance, not string matching)
        if isinstance(e, ExpiredError):
            err_type = "expired"
        elif isinstance(e, ToolNotAuthorized):
            err_type = "tool_not_allowed"
        elif isinstance(e, ConstraintViolation):
            err_type = "constraint_violation"
        else:
            err_type = "authorization_failed"

        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(e),
            constraint_violated=_constraint_field_for_authorization_error(e),
            error_type=err_type,
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
        )
    except TenuoError as e:
        # Other Tenuo errors - log as warning
        logger.warning(f"Tenuo error during authorization for {tool_name}: {e}")
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(e),
            error_type="tenuo_error",
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
        )
    except Exception as e:
        if isinstance(e, (ApprovalRequired, ApprovalDenied, ApprovalVerificationError)):
            raise

        # Catch-all for unexpected runtime errors (fail closed)
        logger.exception(f"Unexpected error during authorization for {tool_name}")
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=f"Internal enforcement error: {str(e)}",
            error_type="internal_error",
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
        )


async def _enforce_tool_call_async_impl(
    tool_name: str,
    tool_args: Dict[str, Any],
    bound_warrant: BoundWarrant,
    *,
    pop_args: Optional[Dict[str, Any]] = None,
    constraint_args: Optional[Dict[str, Any]] = None,
    allowed_tools: Optional[List[str]] = None,
    schemas: Optional[Dict[str, ToolSchema]] = None,
    require_constraints: bool = False,
    verify_mode: "Literal['sign', 'verify']" = "sign",
    precomputed_signature: Optional[bytes] = None,
    authorizer: Optional[Any] = None,
    warrant_chain: Optional[List[Any]] = None,
    trusted_roots: Optional[List[Any]] = None,
    approval_handler: "Optional[ApprovalHandler]" = None,
    approvals: Optional[List[Any]] = None,
    nonce_store: Optional[Any] = None,
    consumption_store: Optional[Any] = None,
) -> EnforcementResult:
    """Async variant of :func:`enforce_tool_call`.

    Identical semantics but awaits async approval handlers natively
    instead of bridging through a thread pool.  Use from ``async def``
    callers (LangGraph ``ainvoke``, MCP client, FastAPI endpoints, etc.)
    to avoid blocking the event loop during approval collection.

    All parameters are identical to :func:`enforce_tool_call` — see its
    docstring for full documentation.
    """
    if not isinstance(bound_warrant, BoundWarrant):
        raise ConfigurationError(
            f"Expected BoundWarrant, got {type(bound_warrant).__name__}. "
            "Use warrant.bind(signing_key) to create a BoundWarrant."
        )

    if verify_mode == "verify":
        if precomputed_signature is None:
            raise ConfigurationError("precomputed_signature is required when verify_mode='verify'")
        if authorizer is None:
            raise ConfigurationError("authorizer is required when verify_mode='verify'")

    warrant_id = getattr(bound_warrant, "id", None)
    schemas = schemas or TOOL_SCHEMAS
    schema = schemas.get(tool_name)

    # ── Python-level policy checks (same as sync) ──
    if allowed_tools is not None and tool_name not in allowed_tools:
        logger.debug(f"Tool '{tool_name}' not in application allowed_tools: {allowed_tools}")
        return EnforcementResult(
            allowed=False, tool=tool_name, arguments=tool_args,
            denial_reason=f"Tool '{tool_name}' not in allowed list for this operation",
            error_type="tool_not_allowed", warrant_id=warrant_id,
        )

    warrant_tools = _get_allowed_tools(bound_warrant)
    _tool_in_warrant = warrant_tools is None or tool_name in warrant_tools

    if _tool_in_warrant and schema and schema.risk_level == "critical":
        constraints = _get_constraints_dict(bound_warrant)
        has_relevant = any(c in constraints for c in schema.recommended_constraints)
        if not has_relevant:
            logger.warning(
                f"Critical tool '{tool_name}' invoked without relevant constraints. "
                f"Has: {list(constraints.keys())}, Needs one of: {schema.recommended_constraints}"
            )
            return EnforcementResult(
                allowed=False, tool=tool_name, arguments=tool_args,
                denial_reason=(
                    f"Critical tool '{tool_name}' requires at least one of: "
                    f"{schema.recommended_constraints}"
                ),
                constraint_violated="missing_constraints",
                error_type="policy_violation", warrant_id=warrant_id,
            )

    if _tool_in_warrant and require_constraints and schema and schema.require_at_least_one:
        constraints = _get_constraints_dict(bound_warrant)
        if not constraints:
            return EnforcementResult(
                allowed=False, tool=tool_name, arguments=tool_args,
                denial_reason=f"Tool '{tool_name}' requires at least one constraint",
                constraint_violated="missing_constraints",
                error_type="policy_violation", warrant_id=warrant_id,
            )

    # ── Rust core authorization (with async approval collection) ──
    # Receipt context for the denial paths. Initialized before the try so
    # every except arm — including ones reached before the sign/verify branch
    # runs — can stamp the chain that was presented, and so a failure during
    # PoP signing cannot leave `_auth` unbound in the handler reporting it.
    warrant_chain = _resolve_presented_parents(warrant_chain, verify_mode=verify_mode)
    _presented_chain = list(warrant_chain) + [bound_warrant.warrant]
    _pop = None
    _auth = None
    _preflight_auth = None
    # Overwritten with the stripped PoP view once derived; the fallback keeps
    # except arms reached before that point from seeing an unbound local.
    _pop_auth_args = tool_args
    try:
        from tenuo_core import evaluate_approval_gates as _evaluate_approval_gates
        from ._pop_canonicalize import constraint_view

        _warrant_obj = bound_warrant.warrant
        # Transport approvals (MCP _approvals, headers) are only consumed when
        # this call's gate fires. Otherwise they must not reach Rust validate().
        _gate_approvals: Optional[List[Any]] = None
        _raw_pop_args = pop_args if pop_args is not None else tool_args
        _raw_constraint_args = (
            constraint_args if constraint_args is not None else tool_args
        )
        # The proof covers the argument map the caller passed, including None.
        # Signed optional fields retain every supplied value for Rust to check.
        _pop_auth_args = _raw_pop_args
        _constraint_auth_args = constraint_view(
            _raw_constraint_args, tool_name, _presented_chain
        )

        if _evaluate_approval_gates(_warrant_obj, tool_name, _pop_auth_args):
            # Refuse, before asking anyone, a call authorization would refuse anyway.
            _preflight_auth = _preflight_authorizer(
                verify_mode=verify_mode,
                authorizer=authorizer,
                trusted_roots=trusted_roots,
                bound_warrant=bound_warrant,
            )
            _refusal = _refusal_before_approval(
                _warrant_obj,
                tool_name,
                _constraint_auth_args,
                chain=_presented_chain,
                authorizer=_preflight_auth,
            )
            if isinstance(_refusal, BaseException):
                return _enforcement_result_from_chain_error_with_logging(
                    _refusal,
                    tool_name,
                    tool_args,
                    warrant_id,
                    constraint_auth_args=_constraint_auth_args,
                    warrant=_warrant_obj,
                    presented_chain=_presented_chain,
                    authorizer=_preflight_auth,
                    pop_auth_args=_pop_auth_args,
                )
            if _refusal is not None:
                _err, _reason, _arg = _refusal
                return EnforcementResult(
                    allowed=False,
                    tool=tool_name,
                    arguments=tool_args,
                    denial_reason=_reason,
                    constraint_violated=_arg,
                    error_type=_err,
                    warrant_id=warrant_id,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=_preflight_auth,
                )

            _gate_approvers = _warrant_obj.required_approvers()
            _gate_threshold = _warrant_obj.approval_threshold()

            if not _gate_approvers:
                return EnforcementResult(
                    allowed=False, tool=tool_name, arguments=tool_args,
                    denial_reason=(
                        f"Approval gate triggered for '{tool_name}' but warrant has "
                        "no required_approvers configured"
                    ),
                    error_type="approval_gate_misconfigured", warrant_id=warrant_id,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=_preflight_auth,
                )

            _would_require = _observed_approval_gate(
                tool_name, tool_args, warrant_id, _gate_threshold, approvals,
                _presented_chain, _pop_auth_args, _constraint_auth_args,
                _preflight_auth,
                warrant=_warrant_obj,
                bound_warrant=bound_warrant,
                verify_mode=verify_mode,
                precomputed_signature=precomputed_signature,
            )
            if _would_require is not None:
                return _would_require

            _gate_approvals = await _collect_approvals_for_approval_gate_async(
                tool_name, _pop_auth_args, bound_warrant,
                _gate_approvers, _gate_threshold,
                approval_handler, approvals,
            )

        _chain_result: Optional[Any] = None

        if verify_mode == "sign":
            if trusted_roots is None:
                trusted_roots = _sign_path_trusted_roots(None, bound_warrant)
                if trusted_roots is None:
                    raise ConfigurationError(
                        "enforce_tool_call requires trusted_roots in the sign path. "
                        "Pass trusted_roots=[issuer_public_key] to enforce_tool_call, "
                        "set BoundWarrant(warrant, key, trusted_roots=[...]) at bind time, "
                        "or call tenuo.configure(trusted_roots=[...]) at application startup. "
                        "Accepting self-signed warrants is not permitted (fail-closed). "
                        "See tenuo_core.Authorizer for details."
                    )

            import time as _time
            from tenuo_core import Authorizer as _Authorizer

            try:
                _warrant = bound_warrant.warrant
                _key = bound_warrant._key
                if _pop is None:
                    _pop = bytes(
                        _warrant.sign(_key, tool_name, _pop_auth_args, int(_time.time()))
                    )
                _auth = _Authorizer(trusted_roots=trusted_roots)
                from .runtime import apply_runtime_revocation
                apply_runtime_revocation(_auth)
                use_split_view = (
                    pop_args is not None
                    or constraint_args is not None
                    or _pop_auth_args != _constraint_auth_args
                )
                if warrant_chain:
                    full_chain = list(warrant_chain) + [_warrant]
                    if use_split_view:
                        _chain_result = _auth.check_chain_with_pop_args(
                            full_chain,
                            tool_name,
                            _pop_auth_args,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                            host_policy_args=_raw_constraint_args,
                        )
                    else:
                        _chain_result = _auth.check_chain(
                            full_chain,
                            tool_name,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                        )
                else:
                    if use_split_view:
                        _chain_result = _auth.authorize_one_with_pop_args(
                            _warrant,
                            tool_name,
                            _pop_auth_args,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                            host_policy_args=_raw_constraint_args,
                        )
                    else:
                        _chain_result = _auth.authorize_one(
                            _warrant,
                            tool_name,
                            _constraint_auth_args,
                            signature=_pop,
                            approvals=_gate_approvals or [],
                        )
                _ns = nonce_store
                if _ns is None:
                    from .nonce import get_default_nonce_store as _get_ns
                    _ns = _get_ns()
                from .nonce import _admit_verified_pop
                if _ns is not None and not _admit_verified_pop(_ns, _pop, _auth):
                    return EnforcementResult(
                        allowed=False, tool=tool_name, arguments=tool_args,
                        denial_reason="PoP replay detected — this exact authorization token was already consumed.",
                        error_type="invalid_pop", warrant_id=warrant_id,
                        presented_chain=_presented_chain,
                        pop_auth_args=_pop_auth_args,
                        authorizer=_auth,
                    )
            except Exception as _exc:
                _reraise_sign_path_approval(_exc, verify_mode)
                return _enforcement_result_from_chain_error_with_logging(
                    _exc,
                    tool_name,
                    tool_args,
                    warrant_id,
                    constraint_auth_args=_constraint_auth_args,
                    warrant=_warrant,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=_auth,
                    verified_pop=_pop,
                )
        else:
            if authorizer is None:
                raise ConfigurationError("authorizer required for verify_mode='verify'")
            from .runtime import apply_runtime_revocation
            apply_runtime_revocation(authorizer)
            try:
                full_chain = list(warrant_chain or []) + [bound_warrant.warrant]

                if bound_warrant.warrant.is_expired():
                    return EnforcementResult(
                        allowed=False, tool=tool_name, arguments=tool_args,
                        denial_reason="Warrant has expired", constraint_violated=None,
                        error_type="expired", warrant_id=warrant_id,
                        presented_chain=_presented_chain,
                        pop_auth_args=_pop_auth_args,
                        authorizer=authorizer,
                    )

                use_split_view = (
                    pop_args is not None
                    or constraint_args is not None
                    or _pop_auth_args != _constraint_auth_args
                )
                if warrant_chain or hasattr(authorizer, "check_chain"):
                    if use_split_view and hasattr(authorizer, "check_chain_with_pop_args"):
                        _chain_result = authorizer.check_chain_with_pop_args(
                            full_chain,
                            tool_name,
                            _pop_auth_args,
                            _constraint_auth_args,
                            signature=precomputed_signature,
                            approvals=_gate_approvals or [],
                            host_policy_args=_raw_constraint_args,
                        )
                    else:
                        _chain_result = authorizer.check_chain(
                            full_chain,
                            tool_name,
                            _constraint_auth_args,
                            signature=precomputed_signature,
                            approvals=_gate_approvals or [],
                        )
                elif use_split_view and hasattr(authorizer, "authorize_one_with_pop_args"):
                    _chain_result = authorizer.authorize_one_with_pop_args(
                        bound_warrant.warrant,
                        tool_name,
                        _pop_auth_args,
                        _constraint_auth_args,
                        signature=precomputed_signature,
                        approvals=_gate_approvals or [],
                        host_policy_args=_raw_constraint_args,
                    )
                else:
                    _chain_result = authorizer.authorize_one(
                        bound_warrant.warrant,
                        tool_name,
                        _constraint_auth_args,
                        signature=precomputed_signature,
                        approvals=_gate_approvals or [],
                    )
            except Exception as chain_err:
                return _enforcement_result_from_chain_error_with_logging(
                    chain_err,
                    tool_name,
                    tool_args,
                    warrant_id,
                    constraint_auth_args=_constraint_auth_args,
                    warrant=bound_warrant.warrant,
                    presented_chain=_presented_chain,
                    pop_auth_args=_pop_auth_args,
                    authorizer=authorizer,
                    verified_pop=precomputed_signature,
                )

        logger.info(
            f"Tool authorized: {tool_name}",
            extra={"tool": tool_name, "warrant_id": bound_warrant.id, "args_keys": list(tool_args.keys())}
        )
        return _allowed_result(
            tool_name,
            tool_args,
            warrant_id,
            _chain_result,
            _auth if verify_mode == "sign" else authorizer,
            consumption_store=consumption_store,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            verified_pop=_pop if verify_mode == "sign" else precomputed_signature,
        )

    except InsufficientApprovals as e:
        logger.debug(f"Insufficient approvals for {tool_name}: {e}")
        return EnforcementResult(
            allowed=False, tool=tool_name, arguments=tool_args,
            denial_reason=str(e),
            error_type="insufficient_approvals",
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
            approval_metadata={
                "got": e.details.get("received", 0) if hasattr(e, "details") else 0,
                "need": e.details.get("required", 0) if hasattr(e, "details") else 0,
            },
        )
    except (InvalidApproval, ApprovalExpired) as e:
        from .config import should_block_violation

        if should_block_violation():
            raise
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=str(e),
            error_type="approval_verification_failed",
            warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=_preflight_auth or authorizer or _auth,
            verified_pop=_pop,
        )
    except ApprovalGateTriggered:
        raise
    except ApprovalRequired as e:
        if verify_mode == "sign":
            raise
        mapped = _enforcement_result_from_chain_error(
            e, tool_name, tool_args, warrant_id
        )
        mapped.presented_chain = _presented_chain
        mapped.pop_auth_args = _pop_auth_args
        mapped.authorizer = authorizer if authorizer is not None else _auth
        return mapped
    except (ConstraintViolation, ExpiredError, ToolNotAuthorized) as e:
        logger.debug(f"Authorization denied for {tool_name}: {e}")
        if isinstance(e, ExpiredError):
            err_type = "expired"
        elif isinstance(e, ToolNotAuthorized):
            err_type = "tool_not_allowed"
        elif isinstance(e, ConstraintViolation):
            err_type = "constraint_violation"
        else:
            err_type = "authorization_failed"
        return EnforcementResult(
            allowed=False, tool=tool_name, arguments=tool_args,
            denial_reason=str(e),
            constraint_violated=_constraint_field_for_authorization_error(e),
            error_type=err_type, warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
        )
    except TenuoError as e:
        logger.warning(f"Tenuo error during authorization for {tool_name}: {e}")
        return EnforcementResult(
            allowed=False, tool=tool_name, arguments=tool_args,
            denial_reason=str(e), error_type="tenuo_error", warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
        )
    except Exception as e:
        if isinstance(e, (ApprovalRequired, ApprovalDenied, ApprovalVerificationError)):
            raise
        logger.exception(f"Unexpected error during authorization for {tool_name}")
        return EnforcementResult(
            allowed=False, tool=tool_name, arguments=tool_args,
            denial_reason=f"Internal enforcement error: {str(e)}",
            error_type="internal_error", warrant_id=warrant_id,
            presented_chain=_presented_chain,
            pop_auth_args=_pop_auth_args,
            authorizer=authorizer if authorizer is not None else _auth,
            verified_pop=_pop,
        )


# =============================================================================
# Tool Filtering
# =============================================================================


def filter_tools_by_warrant(
    tools: List[Any],
    bound_warrant: BoundWarrant,
    *,
    get_name: Optional[Callable[[Any], str]] = None,
) -> List[Any]:
    """
    Filter tools to only those allowed by warrant.

    Used by middleware to present only authorized tools to the LLM,
    improving accuracy by reducing irrelevant options.

    Args:
        tools: List of tools (any type with .name attribute or custom getter)
        bound_warrant: BoundWarrant instance
        get_name: Optional function to extract tool name from tool object.
            Default: uses tool.name, tool.__name__, or repr(tool) as fallback.

    Returns:
        Filtered list containing only tools in the warrant's allowlist.
        If warrant has no tool restrictions, returns all tools.

    Raises:
        ConfigurationError: If bound_warrant is not a BoundWarrant instance.

    Example:
        from tenuo._enforcement import filter_tools_by_warrant

        all_tools = [search_tool, read_tool, delete_tool]
        # Warrant only allows search and read
        allowed = filter_tools_by_warrant(all_tools, bound_warrant)
        # allowed = [search_tool, read_tool]
    """
    if not isinstance(bound_warrant, BoundWarrant):
        raise ConfigurationError(
            f"Expected BoundWarrant, got {type(bound_warrant).__name__}. "
            "Use warrant.bind(signing_key) to create a BoundWarrant."
        )

    if get_name is None:
        # Robust fallback chain for tool name extraction
        def get_name(t: Any) -> str:
            if hasattr(t, "name"):
                return t.name
            if hasattr(t, "__name__"):
                return t.__name__
            return repr(t)

    allowed = _get_allowed_tools(bound_warrant)

    if allowed is None:
        # No tool restriction - allow all
        logger.debug(f"No tool restrictions in warrant, allowing all {len(tools)} tools")
        return tools

    allowed_set: Set[str] = set(allowed)
    filtered = [t for t in tools if get_name(t) in allowed_set]

    logger.debug(
        f"Filtered {len(tools)} tools to {len(filtered)} based on warrant allowlist"
    )

    return filtered


def _collect_runtime_receipt(result: EnforcementResult) -> EnforcementResult:
    from .receipts import collect_enforcement_receipt

    collect_enforcement_receipt(result, getattr(result, "chain_result", None))
    return result


def _apply_observe_mode(result: EnforcementResult) -> EnforcementResult:
    """Observe mode: log what would have been denied and let the call proceed.

    The full decision has already run. Denial fields (including integrity
    error types such as ``invalid_pop``) stay on the result and ``observed`` is
    set, so receipts and control-plane events still record a denial. Argument
    values are never logged, only keys and value type names.
    """
    from .config import should_block_violation

    if result.allowed or should_block_violation():
        return result
    _log_observed_denial(result)
    result.observed = True
    result.allowed = True
    return result


def _log_observed_denial(result: EnforcementResult) -> None:
    """Log one ``OBSERVE: would deny ...`` warning for a denial that proceeds.

    Shared by observe mode and adapter-level equivalents (e.g. a guard's
    ``dry_run``) so every integration reports would-deny decisions the same
    way. Argument values are never logged, only keys and value type names.
    """
    args = result.arguments or {}
    reason_code = result.error_type or "authorization_denied"
    logger.warning(
        "OBSERVE: would deny %s (%s)",
        result.tool,
        reason_code,
        extra={
            "tool": result.tool,
            "args_keys": list(args.keys()),
            "arg_types": {k: type(v).__name__ for k, v in args.items()},
            "error_type": result.error_type,
            "constraint_violated": result.constraint_violated,
            "warrant_id": result.warrant_id,
            "observed": True,
        },
    )


from functools import wraps as _wraps  # noqa: E402


def _clear_idempotency_key() -> None:
    # Cleared first so a call that raises (e.g. ApprovalRequired) cannot leave
    # an earlier call's key in place for the handler.
    from .consumption import _set_current_idempotency_key

    _set_current_idempotency_key(None)


def _publish_idempotency_key(result: EnforcementResult) -> EnforcementResult:
    """Expose the key to the tool handler that runs next in this context."""
    from .consumption import _set_current_idempotency_key

    _set_current_idempotency_key(result.idempotency_key if result.allowed else None)
    return result


# The implementations take these by position; everything else is keyword-only.
_POSITIONAL = ("tool_name", "tool_args", "bound_warrant")


def _check_tool_defaults(
    args: Tuple[Any, ...], kwargs: Dict[str, Any]
) -> Tuple[Dict[str, Any], Dict[str, Any], Optional[EnforcementResult]]:
    """Add the tool's defaults to the checked view of a call.

    ``defaults`` maps each argument the call left out to the value the tool
    will use for it. The default of an argument the warrant marks optional
    joins the constraint view, so the warrant decides it as if the caller had
    sent it. The proof of possession still covers only what the caller sent.

    Returns ``(call, applied, refusal)``: the keyword arguments for the
    implementation, the defaults that joined the check, and a denial when a
    default cannot be read.
    """
    from ._defaults import defaults_to_check

    if len(args) > len(_POSITIONAL):
        raise TypeError(f"expected at most {len(_POSITIONAL)} positional arguments, got {len(args)}")
    call = {**dict(zip(_POSITIONAL, args)), **{k: v for k, v in kwargs.items() if k != "defaults"}}
    defaults = kwargs.get("defaults")
    if not defaults or any(name not in call for name in _POSITIONAL):
        return call, {}, None
    tool_name, tool_args, bound = call["tool_name"], call["tool_args"], call["bound_warrant"]
    signed: Dict[str, Any] = dict(call["pop_args"] if call.get("pop_args") is not None else tool_args or {})
    checked: Dict[str, Any] = dict(
        call["constraint_args"] if call.get("constraint_args") is not None else tool_args or {}
    )
    warrant = getattr(bound, "warrant", bound)
    # Presence is judged by what the caller sent. The checked view can hold a
    # value an extraction config supplied, which the tool itself never receives.
    applied, refusal = defaults_to_check(warrant, tool_name, signed, defaults)
    if refusal is not None:
        argument, reason = refusal
        return call, {}, EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=tool_args,
            denial_reason=reason,
            constraint_violated=argument,
            error_type="constraint_violation",
            warrant_id=getattr(warrant, "id", None),
            presented_chain=[*(call.get("warrant_chain") or []), warrant],
            pop_auth_args=signed,
            authorizer=call.get("authorizer"),
        )
    if applied:
        call["pop_args"] = signed
        call["constraint_args"] = {**checked, **applied}
    return call, applied, None


def _note_checked_default(result: EnforcementResult, applied: Dict[str, Any]) -> EnforcementResult:
    """Tell the caller when the refused value was the tool's default."""
    if applied and not result.allowed:
        from ._defaults import default_note

        note = default_note(result.constraint_violated, applied)
        if note:
            reason = (result.denial_reason or "").rstrip()
            result.denial_reason = f"{reason}{'' if reason.endswith('.') else '.'} {note}" if reason else note
    return result


@_wraps(_enforce_tool_call_impl)
def enforce_tool_call(*args, **kwargs):
    _clear_idempotency_key()
    call, applied, refused = _check_tool_defaults(args, kwargs)
    result = refused if refused is not None else _note_checked_default(_enforce_tool_call_impl(**call), applied)
    return _publish_idempotency_key(_apply_observe_mode(_collect_runtime_receipt(result)))


@_wraps(_enforce_tool_call_async_impl)
async def enforce_tool_call_async(*args, **kwargs):
    _clear_idempotency_key()
    call, applied, refused = _check_tool_defaults(args, kwargs)
    result = (
        refused
        if refused is not None
        else _note_checked_default(await _enforce_tool_call_async_impl(**call), applied)
    )
    return _publish_idempotency_key(_apply_observe_mode(_collect_runtime_receipt(result)))


def parents_from_presented_chain(
    chain: Optional[List[Any]],
    leaf: Any,
) -> List[Any]:
    """Return parent warrants from a full presented stack (leaf last)."""
    if not chain:
        return []
    items = list(chain)
    leaf_id = getattr(leaf, "id", None)
    if items and leaf_id is not None and getattr(items[-1], "id", None) == leaf_id:
        return items[:-1]
    if items and items[-1] is leaf:
        return items[:-1]
    return items


# Mirrors ``MAX_STACK_SIZE`` in tenuo-core/src/wire.rs (256 KiB of CBOR). The
# Rust constant is not exported to Python, so keep the two in sync by hand.
_MAX_STACK_SIZE = 256 * 1024

# Longest string that can legitimately encode a stack of _MAX_STACK_SIZE bytes.
# The decoder allocates the decoded buffer before decode_stack applies its size
# limit, so the input length is checked here, before any stripping or decoding.
#   * Padded base64 of N bytes is 4 * ceil(N / 3) chars (unpadded is shorter).
_MAX_STACK_B64_CHARS = 4 * -(-_MAX_STACK_SIZE // 3)  # 349,528
#   * encode_pem_stack wraps the body at 64 chars per line; allow CRLF endings.
_PEM_LINE_CHARS = 64
_PEM_NEWLINE_CHARS = 2 * -(-_MAX_STACK_B64_CHARS // _PEM_LINE_CHARS)
#   * Plus its header and footer lines, each with a CRLF.
_PEM_ARMOR_CHARS = len("-----BEGIN TENUO WARRANT CHAIN-----") + len("-----END TENUO WARRANT CHAIN-----") + 2 * 2
_MAX_WARRANT_TOKEN_CHARS = _MAX_STACK_B64_CHARS + _PEM_NEWLINE_CHARS + _PEM_ARMOR_CHARS  # 360,524


def _decode_warrant_token(token: str, *, what: str) -> List[Any]:
    """Decode a base64 or PEM warrant token into a root-first list of warrants.

    ``decode_warrant_stack_base64`` accepts an encoded WarrantStack and every
    single-warrant form ``Warrant.from_base64`` accepts (URL-safe base64, PEM,
    whitespace-wrapped), returning a one-element list for the latter.

    Raises:
        ConfigurationError: If the token is empty, longer than any encoding of
            a maximum-size stack (checked before decoding), or does not decode.
    """
    from tenuo_core import decode_warrant_stack_base64

    if len(token) > _MAX_WARRANT_TOKEN_CHARS:
        raise ConfigurationError(
            f"{what} is {len(token)} characters, exceeding the {_MAX_WARRANT_TOKEN_CHARS} character "
            f"limit for an encoded warrant stack ({_MAX_STACK_SIZE} bytes)."
        )
    text = token.strip()
    if not text:
        raise ConfigurationError(f"{what} is an empty string")
    try:
        return list(decode_warrant_stack_base64(text))
    except Exception as e:
        raise ConfigurationError(f"Failed to decode {what}: {e}") from e


def _coerce_chain_entry(entry: Any, *, what: str, allow_bound: bool) -> Any:
    """Return one chain entry as a Warrant (or a BoundWarrant leaf when allowed)."""
    from tenuo_core import Warrant

    if isinstance(entry, BoundWarrant):
        return entry if allow_bound else entry.warrant
    if isinstance(entry, Warrant):
        return entry
    if isinstance(entry, str):
        decoded = _decode_warrant_token(entry, what=what)
        if len(decoded) != 1:
            raise ConfigurationError(
                f"{what} is a {len(decoded)}-warrant stack; each entry must be a single warrant. "
                "Pass the whole stack as the warrant instead."
            )
        return decoded[0]
    raise ConfigurationError(f"{what} must be a Warrant or base64 warrant token, got {type(entry).__name__}.")


def split_presented_warrant(
    value: Any,
    warrant_chain: Optional[Sequence[Any]] = None,
) -> Tuple[Any, Optional[List[Any]]]:
    """Split a presented warrant into ``(leaf, parents)`` for enforcement.

    A delegated warrant only verifies when the path back to a trusted root
    travels with it. Adapters accept that path in two equivalent forms and
    call this helper to normalize both:

    * ``value`` is the leaf and ``warrant_chain`` lists its parents,
      root-first and **excluding** the leaf (same semantics as
      ``enforce_tool_call(warrant_chain=...)`` and LangGraph).
    * ``value`` is the whole chain as one token: an encoded WarrantStack
      string (``encode_warrant_stack([root, ..., leaf])``) or a root-first
      list/tuple of warrants. The last element is the leaf; the rest are
      the parents.

    Args:
        value: A Warrant, BoundWarrant, base64 warrant or WarrantStack token,
            root-first list/tuple of warrants, or None. Any other object is
            returned unchanged as the leaf.
        warrant_chain: Optional explicit parents (Warrant objects or base64
            single-warrant tokens), root-first, excluding the leaf.

    Returns:
        ``(leaf, parents)``. ``parents`` is None when no parents were
        presented, so ``enforce_tool_call`` still falls back to an ambient
        ``chain_scope()``. An empty ``warrant_chain`` is treated as None.

    Raises:
        ConfigurationError: If a token does not decode, an entry has the wrong
            type, a list is empty, or a multi-warrant stack is combined with an
            explicit ``warrant_chain`` (ambiguous; pass one or the other).

    This only reshapes what was presented. Verification is unchanged: the
    Rust core still checks every link back to a trusted root and the leaf's
    own constraints.
    """
    parents: Optional[List[Any]] = None
    if warrant_chain is not None:
        if isinstance(warrant_chain, (str, bytes)) or not isinstance(warrant_chain, (list, tuple)):
            raise ConfigurationError(
                "warrant_chain must be a list of parent warrants (root-first, excluding the leaf), "
                f"got {type(warrant_chain).__name__}. To present an encoded WarrantStack, pass it as the warrant."
            )
        parents = [
            _coerce_chain_entry(p, what=f"warrant_chain[{i}]", allow_bound=False) for i, p in enumerate(warrant_chain)
        ] or None

    if isinstance(value, str):
        items: List[Any] = _decode_warrant_token(value, what="warrant token")
    elif isinstance(value, (list, tuple)):
        if not value:
            raise ConfigurationError("Warrant chain is empty; expected [root, ..., leaf].")
        last = len(value) - 1
        items = [_coerce_chain_entry(w, what=f"warrant[{i}]", allow_bound=(i == last)) for i, w in enumerate(value)]
    else:
        return value, parents

    leaf, stack_parents = items[-1], items[:-1]
    if stack_parents and parents is not None:
        raise ConfigurationError(
            "Received both a multi-warrant stack and an explicit warrant_chain. "
            "Pass the full chain one way: either the stack as the warrant, or the leaf plus warrant_chain."
        )
    return leaf, (stack_parents or parents)


class VerificationOnlyKey:
    """Sentinel used when binding a warrant for inbound verify. Never signs."""


def verify_inbound_call(
    *,
    tool_name: str,
    tool_args: Dict[str, Any],
    warrant: Any,
    pop_signature: Optional[bytes],
    authorizer: Any,
    warrant_chain: Optional[List[Any]] = None,
    approvals: Optional[List[Any]] = None,
    pop_args: Optional[Dict[str, Any]] = None,
    constraint_args: Optional[Dict[str, Any]] = None,
    approval_handler: Optional[Any] = None,
    apply_observe: bool = True,
    consumption_store: Optional[Any] = None,
    check_replay: bool = False,
    nonce_store: Optional[Any] = None,
    replay_admissions: Optional[Any] = None,
    defaults: Optional[Mapping[str, Any]] = None,
) -> EnforcementResult:
    """Shared inbound PEP. Adapters must not call Authorizer directly.

    ``defaults`` maps each argument the call left out to the value the tool
    will use for it. The default of an argument the warrant marks optional is
    checked as if the caller had sent it; the proof still covers only what was
    sent.

    ``check_replay`` rejects a PoP signature the nonce store has already
    admitted (``nonce_store``, else the process-wide store when enabled).
    Set it once per request: callers that verify the same request more than
    once can share a request-scoped ``replay_admissions`` object. Every call
    still performs full authorization. Adapters with later local gates must
    defer nonce admission until those gates succeed.
    """
    _clear_idempotency_key()
    if authorizer is None:
        raise ConfigurationError("verify_inbound_call requires an Authorizer")
    if pop_signature is None:
        missing = MissingSignature(
            "precomputed_signature is required when verify_mode='verify'"
        )
        result = _enforcement_result_from_chain_error_with_logging(
            missing,
            tool_name,
            tool_args,
            getattr(warrant, "id", None),
            constraint_auth_args=constraint_args or tool_args,
            warrant=warrant,
            presented_chain=[*(warrant_chain or []), warrant],
            authorizer=authorizer,
            pop_auth_args=pop_args or tool_args,
        )
        observed = _apply_observe_mode(result) if apply_observe else result
        if observed.observed:
            return _publish_idempotency_key(observed)
        raise missing
    bind = getattr(warrant, "bind", None)
    if not callable(bind):
        raise ConfigurationError("verify_inbound_call requires a Warrant with bind()")
    bound = bind(VerificationOnlyKey())
    call, applied, refused = _check_tool_defaults(
        (),
        dict(
            tool_name=tool_name,
            tool_args=tool_args,
            bound_warrant=bound,
            verify_mode="verify",
            precomputed_signature=pop_signature,
            authorizer=authorizer,
            warrant_chain=warrant_chain or [],
            approvals=approvals,
            pop_args=pop_args,
            constraint_args=constraint_args,
            approval_handler=approval_handler,
            consumption_store=consumption_store,
            nonce_store=nonce_store,
            verify_replay=check_replay,
            replay_admissions=replay_admissions,
            defaults=defaults,
        ),
    )
    result = refused if refused is not None else _note_checked_default(_enforce_tool_call_impl(**call), applied)
    return _publish_idempotency_key(_apply_observe_mode(result) if apply_observe else result)


__all__ = [
    "EnforcementResult",
    "DenialPolicy",
    "DenialResult",
    "VerificationOnlyKey",
    "enforce_tool_call",
    "enforce_tool_call_async",
    "verify_inbound_call",
    "parents_from_presented_chain",
    "split_presented_warrant",
    "filter_tools_by_warrant",
    "handle_denial",
]
