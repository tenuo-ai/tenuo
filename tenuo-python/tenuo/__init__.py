"""
Tenuo Python SDK: task-scoped authorization for AI agents

80% API - The essentials for most users:

    from tenuo import (
        # Authority (the core primitives)
        mint, grant, Capability, Warrant,
        # Protection
        guard, guard_tools,
        # Constraints
        Pattern, Range, OneOf, Exact, AnyValue,  # AnyValue = Wildcard for zero-trust
        # Composites
        AnyOf, All, Not,  # AnyOf = OR, All = AND
        # Security (from Rust core - can be embedded in Warrants)
        Subpath, UrlSafe, Shlex,  # Path traversal, SSRF, shell injection protection
        # Setup (usually once at startup)
        configure, auto_configure, SigningKey, PublicKey,
    )

For advanced usage, import from submodules:

    from tenuo.exceptions import AuthorizationDenied, MonotonicityError, ...
    from tenuo.audit import AuditEvent, AuditLogger, ...
    from tenuo.templates import FileReader, WebSearcher, ...
"""

# =============================================================================
# Extension guard — must run before any tenuo_core import so that
# TENUO_REQUIRE_EXTENSION=1 fails at process start, not later.
# =============================================================================
import warnings

from tenuo.warrant_template import WarrantTemplate

from tenuo._extension import EXTENSION_AVAILABLE as _EXTENSION_AVAILABLE  # noqa: F401


# =============================================================================
# Helpers
# =============================================================================

def now() -> int:
    """Return current Unix timestamp for PoP signatures.

    This is a convenience helper for non-Temporal use cases.

    Usage:
        from tenuo import now
        pop = warrant.sign(key, "tool", args, timestamp=now())

    For Temporal workflows, use workflow.now().timestamp() instead.
    """
    import time
    return int(time.time())


# =============================================================================
# Core Types (from Rust)
# =============================================================================
from tenuo_core import (  # type: ignore
    CEL,
    DEFAULT_WARRANT_TTL_SECS,
    # Protocol constants
    MAX_DELEGATION_DEPTH,
    MAX_WARRANT_SIZE,
    MAX_WARRANT_TTL_SECS,
    All,
    # Advanced constraints
    AnyOf,
    ApprovalMetadata,
    # Approval cryptography
    ApprovalPayload,
    Authorizer,
    # Chain verification
    ChainStep,
    ChainVerificationResult,
    VerifiedApproval,
    Cidr,
    CompiledMcpConfig,
    Contains,
    Exact,
    McpConfig,
    Not,
    NotOneOf,
    OneOf,
    # Common constraints
    Pattern,
    PublicKey,
    Range,
    Regex,
    # Revocation
    RevocationRequest,
    SignedApproval,
    SignedRevocationList,
    Signature,
    SigningKey,
    SrlBuilder,
    Subset,
    UrlPattern,
    Warrant,
    Wildcard,
    validate_attenuation,
    verify_receipt,
)
from tenuo_core import (
    py_build_approval_context_attestation as build_approval_context_attestation,
    py_verify_approval_context_attestation as verify_approval_context_attestation,
)
from tenuo_core import (
    py_compute_request_hash as compute_request_hash,
)
from tenuo_core import (
    ApprovalGateInspection,
    ApprovalRequirement,
    approval_requirement,
    evaluate_approval_gates,
    inspect_approval_gate,
)
from tenuo_core import (
    decode_warrant_stack_base64,
    encode_warrant_stack,
)

from ._native_patch import patch_native as _patch_native
from .arguments import parse_strict_json

# Wildcard: allow any value for a field in a closed-world constraint set.
# `Any` used to alias Wildcard and collided with the OR combinator (`AnyOf`).
AnyValue = Wildcard

# =============================================================================
# 80% API - What most users need
# =============================================================================

# Setup
from .config import (
    auto_configure,
    configure,
    is_audit_mode,
    is_configured,
    is_enforce_mode,
    is_observe_mode,
    reset_config,
    resolve_trusted_roots,
    should_block_violation,
)

# Nonce store for PoP replay prevention
from .nonce import (
    NonceStore,
    disable_default_nonce_store,
    enable_default_nonce_store as enable_nonce_store,
    get_default_nonce_store,
)

# At-most-once use of approvals
from .consumption import (
    ApprovalConsumptionStore,
    current_idempotency_key,
    disable_default_consumption_store,
    enable_default_consumption_store as enable_approval_consumption,
    get_default_consumption_store,
)

# Constraints
from .constraints import Capability, Shlex, Subpath, UrlSafe, path_glob

# Authority context managers
from .scoped import (
    grant,
    mint,
    mint_sync,
)

# Constraint aliases (shorter names for common use)
# Path = Subpath, Url = UrlSafe, Cmd = Shlex
Path = Subpath
Url = UrlSafe
Cmd = Shlex

# One-line guard (auto-inference)
import tenuo.builder  # noqa: F401 - Adds Warrant.mint_builder()
import tenuo.keys  # noqa: F401 - Adds SigningKey.from_env(), PublicKey.from_env()

# =============================================================================
# Initialize extensions (must run)
# =============================================================================
import tenuo.warrant_ext  # noqa: F401

# BoundWarrant (common result of warrant.bind())
from .bound_warrant import BoundWarrant

# Framework-agnostic enforcement (what every adapter calls under the hood)
from ._enforcement import EnforcementResult, enforce_tool_call, enforce_tool_call_async

# Holder runtime (identity, connect token, session lifecycle)
from .connect import ConnectToken
from .identity import HolderIdentity
from .runtime import Runtime, Session, bind_runtime, get_runtime

# Protection decorator
from .decorators import (
    chain_scope,
    guard as _guard_decorator,  # Import with temp name to avoid module shadowing
    key_scope,
    warrant_scope,
)

# Diagnostics
from .diagnostics import diagnose, info

# Essential errors only
from .exceptions import (
    AuthorizationDenied,  # Rich error with diff support
    ConfigurationError,
    ConstraintViolation,
    ApprovalGateTriggered,
    MonotonicityError,
    ScopeViolation,  # Authorization scope exceeded
    TenuoError,
)

# Error explanation
from .explain import explain, explain_str

# Auto-guard (import with alias to avoid shadowing decorator.guard)
from .guard import guard as auto_guard

# Key management
from .keys import KeyRegistry, Keyring

# LangChain integration
from .langchain import (
    LANGCHAIN_AVAILABLE,
    auto_protect,
    guard_agent,
    guard_tools,
)

# Validation result
from .validation import ValidationResult

_patch_native(Warrant, "bind", BoundWarrant.bind_warrant)

# Ensure guard refers to the decorator function, not the guard module
# The guard module is available as auto_guard
guard = _guard_decorator
del _guard_decorator  # Clean up temporary name

from tenuo.approval import (  # noqa: E402
    ApprovalDenied,
    ApprovalRequest,
    ApprovalRequired,
    ApprovalTimeout,
    ApprovalVerificationError,
    auto_approve,
    auto_deny,
    cli_prompt,
    sign_approval,
    warrant_expires_at_unix,
)
from tenuo.cp_approval import (  # noqa: E402
    APPROVAL_FLOW_SCHEMA_VERSION,
    ControlPlaneApprovalRequestV1,
    ControlPlaneApprovalResponseV1,
    build_control_plane_approval_request_v1,
    signed_approvals_from_response,
    verify_control_plane_approval_request_v1,
)
from tenuo.cp_transport import (  # noqa: E402
    submit_control_plane_approval_request_v1,
)

# =============================================================================
# 80% API Exports
# =============================================================================
__all__ = [
    "WarrantTemplate",
    # Authority (the core primitives)
    "mint",
    "mint_sync",
    "grant",
    "Capability",
    "Warrant",
    # Core types
    "BoundWarrant",
    "ConnectToken",
    "HolderIdentity",
    "Runtime",
    "Session",
    "get_runtime",
    "bind_runtime",
    "Authorizer",
    "verify_receipt",
    # Enforcement (framework-agnostic; adapters call these)
    "enforce_tool_call",
    "enforce_tool_call_async",
    "EnforcementResult",
    # Chain verification (returned by Authorizer.authorize_one / check_chain)
    "ChainVerificationResult",
    "ChainStep",
    "VerifiedApproval",
    # WarrantStack transport
    "encode_warrant_stack",
    "decode_warrant_stack_base64",
    # Approval cryptography
    "ApprovalPayload",
    "SignedApproval",
    "ApprovalMetadata",
    "build_approval_context_attestation",
    "verify_approval_context_attestation",
    "compute_request_hash",
    "warrant_expires_at_unix",
    "APPROVAL_FLOW_SCHEMA_VERSION",
    "ControlPlaneApprovalRequestV1",
    "ControlPlaneApprovalResponseV1",
    "build_control_plane_approval_request_v1",
    "verify_control_plane_approval_request_v1",
    "signed_approvals_from_response",
    "submit_control_plane_approval_request_v1",
    # Revocation
    "RevocationRequest",
    "SignedRevocationList",
    "SrlBuilder",
    # Setup
    "configure",
    "auto_configure",
    "reset_config",
    "is_configured",
    "is_observe_mode",
    "is_audit_mode",
    "is_enforce_mode",
    "should_block_violation",
    "resolve_trusted_roots",
    "SigningKey",
    "Signature",
    "PublicKey",
    # Protection
    "guard",
    "guard_tools",
    "guard_agent",
    "auto_protect",
    "LANGCHAIN_AVAILABLE",
    # Context
    "warrant_scope",
    "key_scope",
    "chain_scope",
    # Timestamp helper (use in warrant.sign() calls; in Temporal use workflow.now())
    "now",
    # Common constraints
    "Pattern",
    "Exact",
    "validate_attenuation",
    "OneOf",
    "Range",
    "Contains",
    "Wildcard",
    "AnyValue",  # Alias for Wildcard
    "Any",  # Deprecated alias for AnyValue; do not confuse with AnyOf
    # Advanced constraints
    "AnyOf",  # OR composite (at least one must match)
    "All",  # AND composite (all must match)
    "Not",  # Negation
    "NotOneOf",  # Exclude values
    "Subset",  # List must be subset
    "Cidr",  # IP network range
    "UrlPattern",  # URL matching
    "Regex",  # Regular expression
    "CEL",  # Common Expression Language
    # Protocol constants
    "MAX_DELEGATION_DEPTH",
    "MAX_WARRANT_TTL_SECS",
    "DEFAULT_WARRANT_TTL_SECS",
    "MAX_WARRANT_SIZE",
    # MCP configuration
    "McpConfig",
    "CompiledMcpConfig",
    # Python-only security constraints
    "Subpath",  # Secure path containment (path traversal protection)
    "UrlSafe",  # SSRF protection (IP/domain blocking)
    "Shlex",  # Shell injection protection (command validation)
    "path_glob",  # Subpath + Pattern: traversal-safe filesystem glob
    # Constraint aliases (shorter names)
    "Path",  # Alias for Subpath
    "Url",  # Alias for UrlSafe
    "Cmd",  # Alias for Shlex
    # One-line guard
    "auto_guard",  # guard() with auto-inference
    # Errors (essential only)
    "TenuoError",
    "ConstraintViolation",
    "MonotonicityError",
    "ConfigurationError",
    "AuthorizationDenied",  # Rich error with diff support
    "ApprovalGateTriggered",  # Approval gate fired — approval required
    "evaluate_approval_gates",  # Check if an approval gate would fire for a tool call
    "approval_requirement",  # Typed gate preflight: not_gated / exempt / required
    "inspect_approval_gate",  # none / whole_tool / conditional, without evaluating args
    "ApprovalRequirement",
    "ApprovalGateInspection",
    "ScopeViolation",  # Authorization scope exceeded
    # Error explanation
    "explain",
    "explain_str",
    # Diagnostics
    "diagnose",
    "info",
    # Result types
    "ValidationResult",
    "parse_strict_json",
    # Key management
    "KeyRegistry",
    "Keyring",
    # Human-in-the-loop (SignedApproval; warrant approval gates)
    "ApprovalRequest",
    "ApprovalRequired",
    "ApprovalDenied",
    "ApprovalTimeout",
    "ApprovalVerificationError",
    "sign_approval",
    "cli_prompt",
    "auto_approve",
    "auto_deny",
    # PoP replay prevention
    "NonceStore",
    "enable_nonce_store",
    "disable_default_nonce_store",
    "get_default_nonce_store",
    # At-most-once approvals
    "ApprovalConsumptionStore",
    "enable_approval_consumption",
    "disable_default_consumption_store",
    "get_default_consumption_store",
    "current_idempotency_key",
]

__version__ = "0.3.10"


def __getattr__(name: str):
    if name == "Any":
        warnings.warn(
            "tenuo.Any is deprecated; use tenuo.AnyValue or tenuo.Wildcard",
            DeprecationWarning,
            stacklevel=2,
        )
        return Wildcard
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
