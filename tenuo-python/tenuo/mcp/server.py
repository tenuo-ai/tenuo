"""
Server-side MCP Warrant Verification for Tenuo.

Framework-agnostic helper for verifying Tenuo warrants inside MCP server tool
handlers. Works with fastmcp, the raw MCP SDK, or any custom server that
receives tool call arguments as a plain dict.

Usage pattern
-------------
1. Build an ``MCPVerifier`` once at server startup:

    from tenuo import Authorizer, CompiledMcpConfig, McpConfig, PublicKey
    from tenuo.mcp import MCPVerifier

    authorizer = Authorizer(
        trusted_roots=[PublicKey.from_bytes(bytes.fromhex(ISSUER_PUBLIC_KEY_HEX))]
    )
    config = CompiledMcpConfig.compile(McpConfig.from_file("mcp-config.yaml"))
    verifier = MCPVerifier(authorizer=authorizer, config=config)

2. Call ``verify()`` or ``verify_or_raise()`` inside each tool handler.

   Raw handlers that receive the full request params pass ``params.meta`` so the
   verifier can read the warrant from the ``tenuo`` key. ``_meta`` is the wire
   name; the parsed attribute is ``meta`` on both SDK lines::

    # Low-level handler form: the whole CallToolRequestParams is available.
    async def handle_call_tool(req: types.CallToolRequest) -> types.ServerResult:
        params = req.params
        result = verifier.verify(params.name, params.arguments or {}, meta=params.meta)
        result.raise_if_denied()
        return execute_tool(result.clean_arguments)

   ``params.meta`` is a model on MCP 1.x and a plain dict on 2.x; ``verify()``
   accepts either.

   Note: ``fastmcp`` does not pass ``_meta`` into Python tool parameters. Use
   :class:`tenuo.mcp.fastmcp_middleware.TenuoMiddleware` (re-exported as
   ``tenuo.mcp.TenuoMiddleware`` when the ``tenuo[fastmcp]`` extra is installed) to verify using
   the same :class:`MCPVerifier` path while reading metadata from the wire
   request context, or use the raw MCP SDK handler form above.

3. For raw JSON-RPC servers, handle errors explicitly:

    try:
        result = verifier.verify(tool_name, arguments, meta=meta)
        result.raise_if_denied()
    except MCPAuthorizationError as e:
        return {"jsonrpc": "2.0", "id": req_id, "error": e.to_jsonrpc_error()}
    execute_tool(result.clean_arguments)

``CompiledMcpConfig`` and PoP signatures
-----------------------------------------
The PoP signature is computed by the core from the argument JSON text.
``None`` is JSON null and stays in that text. ``CompiledMcpConfig``
extraction — field renaming, coercion, defaults — runs separately and feeds
only the constraint-matching path. PoP parity depends on both sides calling
the core with the same argument text, not on the extraction schema.
``SecureMCPClient`` builds that text from the wire arguments and asks the
core to sign it.

Warrant transport
-----------------
Clients inject warrants via ``SecureMCPClient(inject_warrant=True)``, which
embeds Tenuo metadata in ``params._meta`` — the MCP spec's designated
extension point::

    {
      "name": "read_file",
      "arguments": {"path": "/data/log.txt"},
      "_meta": {
        "tenuo": {
          "warrant":   "<base64>",
          "signature": "<base64>",
          "approvals": ["<base64>", ...]
        }
      }
    }

Some MCP gateways discard ``params._meta``. For those paths,
``SecureMCPClient(inject_warrant="argument")`` sends the same envelope in the
reserved ``arguments._tenuo`` key. ``MCPVerifier`` removes that key before PoP
verification, constraint extraction, and returning ``clean_arguments``. If
both carriers are present, they must be identical or verification fails.

Use a middleware so tool signatures stay plain: :class:`TenuoMiddleware` on
FastMCP, or :class:`~tenuo.mcp.mcpserver_middleware.TenuoServerMiddleware` on
the official SDK's ``MCPServer`` (``mcp>=2``). Both remove ``_tenuo`` before
the SDK validates and dispatches the call. With ``TenuoServerMiddleware``,
register tools using ``@authorization.tool(mcp)`` so the final arguments
are checked after SDK validation and before the effect. Callers must explicitly
supply defaults; SDK changes to the verified arguments fail closed.
A decorated tool cannot declare
``_tenuo`` itself: the SDK builds a pydantic model from the signature, and
pydantic rejects field names with a leading underscore. Only a raw
``tools/call`` handler can pass the carrier through by hand::

    async def handle_call_tool(req: types.CallToolRequest) -> types.ServerResult:
        params = req.params
        result = verifier.verify(params.name, params.arguments or {}, meta=params.meta)
        result.raise_if_denied()
        return execute_tool(result.clean_arguments)

On the server, ``MCPVerifier.verify()`` reads ``_meta`` via its ``meta``
parameter and automatically falls back to ``arguments._tenuo``. Pass
``req.params.meta`` from a raw handler that receives the full
``CallToolRequest``: ``_meta`` is the wire name, and the parsed attribute is
``meta`` on both SDK lines. It arrives as a model on 1.x and a dict on 2.x, and
``verify()`` accepts either.

Approval gate flow
------------------
If a warrant embeds approval gates and the tool call triggers one::

    result = verifier.verify("transfer", arguments)
    # result.allowed             → False
    # result.is_approval_required → True
    # result.jsonrpc_error_code  → -32002

The client must obtain ``SignedApproval`` objects from authorized approvers and
re-submit the call with those approvals serialized into ``_meta.tenuo.approvals``.

Denial codes
------------
- ``-32602`` — Invalid params (missing required extraction field)
- ``-32001`` — Access denied (constraint violation, expired, bad signature …)
- ``-32002`` — Approval required (approval gate triggered, re-submit with approvals)

``to_jsonrpc_error()`` renders these as a JSON-RPC error. The FastMCP and
``MCPServer`` middlewares instead return a tool result with ``isError`` set and
the code in ``structuredContent.tenuo.code``.

Replay
------
Without ``nonce_store`` (or ``enable_default_nonce_store()``) an identical
envelope is accepted again until its PoP window closes. With one, two
legitimate identical calls in the same 30-second PoP window share a signature
and the second is rejected.
"""

from __future__ import annotations

import copy
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .._arg_types import argument_type_mismatches
from .._pop_canonicalize import constraint_view
from ..meta import _capture_arguments
from ..approval import ApprovalRequired
from ..exceptions import (
    ApprovalExpired,
    ApprovalGateTriggered,
    ConstraintViolation,
    ExpiredError,
    InsufficientApprovals,
    InvalidApproval,
    MissingSignature,
    SignatureInvalid,
    SignatureMismatch,
    TenuoError,
    ToolNotAuthorized,
)

logger = logging.getLogger(__name__)

MAX_WARRANT_B64_BYTES = 64 * 1024
MAX_SIGNATURE_B64_BYTES = 4 * 1024
MAX_APPROVAL_B64_BYTES = 8 * 1024
MAX_APPROVALS_COUNT = 64


def _coerce_meta(meta: Any) -> Optional[Dict[str, Any]]:
    """Accept request ``_meta`` as either a mapping or the SDK's model.

    MCP 1.x parses ``_meta`` into a ``RequestParams.Meta`` model while 2.x leaves
    it a plain dict, so a handler forwarding ``params.meta`` straight through
    would work on only one line. Both are accepted here rather than pushing the
    conversion onto every caller.

    An unrecognised type yields ``None``, which drops the Tenuo envelope and so
    denies the call when a warrant is required.
    """
    if meta is None:
        return None
    if isinstance(meta, Mapping):
        return dict(meta)
    model_dump = getattr(meta, "model_dump", None)
    if callable(model_dump):
        dumped = model_dump(mode="python", exclude_none=True)
        if isinstance(dumped, Mapping):
            return dict(dumped)
    logger.warning(
        "Ignoring request _meta of unsupported type %s; pass params.meta or a dict",
        type(meta).__name__,
    )
    return None


def _access_denial_reason(exc: BaseException) -> str:
    """Human-facing denial with hints for the most common integration mistakes."""
    base = f"Access denied: {exc}"
    if isinstance(exc, SignatureInvalid):
        return (
            f"{base} PoP covers the core's reading of the argument JSON, including null. "
            "Check that the client signs with the same key bound in the warrant and "
            "that the timestamp has not drifted beyond the PoP window."
        )
    if isinstance(exc, SignatureMismatch):
        return (
            f"{base} PoP was verified structurally but does not match this warrant/holder "
            "or the argument JSON the core signed. The client and server must both "
            "call the core envelope with that text."
        )
    if isinstance(exc, MissingSignature):
        return (
            f"{base} Ensure the client sends a PoP signature in "
            "_meta.tenuo.signature or arguments._tenuo.signature."
        )
    return base


_INDEX_SEGMENT = re.compile(r"\+?[0-9]+")


def _segment_reads(segment: str, key: Any, in_list: bool) -> bool:
    """Whether a config path segment reads ``key`` the way the core does.

    The core treats ``*`` as a list wildcard, an integer as a list index,
    and anything else as an object field.
    """
    if in_list:
        return segment == "*" or (_INDEX_SEGMENT.fullmatch(segment) is not None and int(segment) == key)
    return segment != "*" and _INDEX_SEGMENT.fullmatch(segment) is None and segment == key


def _unread_arguments(args: Mapping[str, Any], rule_paths: List[List[str]]) -> List[Tuple[str, Any]]:
    """Argument values no config rule reads, as ``(dotted path, value)`` pairs.

    A rule reads the whole value at its path, nested keys included. A value
    on the way to a rule that is not a container (``query: "x"`` for a rule
    on ``query.table``) is unread too.
    """
    unread: List[Tuple[str, Any]] = []

    def walk(node: Any, prefix: List[str], candidates: List[List[str]]) -> bool:
        """Walk a container and report whether any rule reached its value."""
        read_any = False
        in_list = isinstance(node, list)
        items = enumerate(node) if in_list else node.items()
        for key, value in items:
            path = prefix + [str(key)]
            matched = [rest[1:] for rest in candidates if _segment_reads(rest[0], key, in_list)]
            if any(not rest for rest in matched):
                read_any = True
                continue
            if matched and isinstance(value, (Mapping, list)):
                unread_before = len(unread)
                child_read = walk(value, path, matched)
                read_any = read_any or child_read
                # An empty container (or a chain of empty containers) never
                # reaches the configured leaf and is therefore still unread.
                if not child_read and len(unread) == unread_before:
                    unread.append((".".join(path), value))
            else:
                unread.append((".".join(path), value))
        return read_any

    walk(args, [], [p for p in rule_paths if p])
    return unread


def _apply_default(arguments: Dict[str, Any], path: List[str], value: Any) -> bool:
    """Set a config default at an absent ``path`` so the tool receives it.

    Returns False when the path cannot be built (a list index, or a non-object
    on the way), True when the value is present or was set.
    """
    if any(seg == "*" or _INDEX_SEGMENT.fullmatch(seg) for seg in path):
        return False
    node: Any = arguments
    for seg in path[:-1]:
        if not isinstance(node, dict):
            return False
        node = node.setdefault(seg, {})
    if not isinstance(node, dict):
        return False
    leaf = path[-1]
    if leaf in node:
        return node[leaf] == value
    node[leaf] = copy.deepcopy(value)
    return True


def _closed_world_config_view(
    config: Any,
    tool_name: str,
    args: Dict[str, Any],
    extracted: Dict[str, Any],
    defaulted_fields: List[str],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Make ``CompiledMcpConfig`` extraction closed-world, like raw mode.

    Returns ``(clean_arguments, constraints)``. Arguments no rule reads are
    added to the constraints under their dotted path, so the warrant decides
    them as unknown fields (denied unless it allows unknown fields). A config
    default the core applied for a missing argument is written into
    ``clean_arguments``, so the tool runs with the value that was checked
    instead of its own default.

    Raises ``ValueError`` when that cannot be done safely.
    """
    tool_rules = getattr(config, "tool_rules", None)
    rules = tool_rules(tool_name) if callable(tool_rules) else None
    if not isinstance(rules, list):
        raise ValueError("Extraction config does not list its rules for this tool; refusing to check it open-world")
    body_rules = [r for r in rules if isinstance(r, Mapping) and r.get("source") == "body"]
    rule_paths = [str(r.get("path", "")).split(".") for r in body_rules]

    constraints = dict(extracted)
    for dotted, value in _unread_arguments(args, rule_paths):
        if dotted in constraints:
            raise ValueError(f"Argument '{dotted}' is not read by the extraction config but has the name of a constraint")
        constraints[dotted] = value

    clean_arguments = copy.deepcopy(args)
    defaulted = set(defaulted_fields)
    for rule in body_rules:
        field = str(rule.get("field", ""))
        if field not in defaulted:
            continue
        path = str(rule.get("path", "")).split(".")
        if not _apply_default(clean_arguments, path, rule.get("default")):
            raise ValueError(f"Config default for '{rule.get('path')}' cannot be passed to the tool")
    return clean_arguments, constraints


# ---------------------------------------------------------------------------
# Result and exception types
# ---------------------------------------------------------------------------


@dataclass
class MCPVerificationResult:
    """Result of server-side MCP warrant verification.

    Returned by :class:`MCPVerifier` and :func:`verify_mcp_call`.

    On success ``allowed`` is ``True`` and ``clean_arguments`` is safe to
    pass directly to the tool handler.  On failure ``allowed`` is ``False``
    and ``denial_reason`` / ``jsonrpc_error_code`` carry the details.
    """

    allowed: bool
    """Whether the tool call is authorized."""

    tool: str
    """MCP tool name."""

    clean_arguments: Dict[str, Any]
    """Tool arguments safe to pass to the tool handler."""

    constraints: Dict[str, Any]
    """Constraint values that were checked against the warrant."""

    warrant_id: Optional[str] = field(default=None)
    """Warrant ID for audit logging, extracted from the warrant when available."""

    denial_reason: Optional[str] = field(default=None)
    """Human-readable denial reason, populated when ``allowed`` is ``False``."""

    jsonrpc_error_code: Optional[int] = field(default=None)
    """JSON-RPC 2.0 error code:

    - ``-32602`` — Invalid params (extraction failed, missing required field)
    - ``-32001`` — Access denied (constraint violation, expired, bad signature …)
    - ``-32002`` — Approval required (approval gate triggered)
    """

    request_hash: Optional[str] = field(default=None)
    """Rust-computed request hash (hex), populated when an approval gate fires (``-32002``).

    Clients need this to submit the correct hash to the approval service without
    re-deriving it from ``(warrant_id, tool, args, holder_key)``.
    """

    approval_metadata: Optional[Dict[str, Any]] = field(default=None)
    """Structured approval counts for ``-32002`` responses (``got`` / ``need``)."""

    error_type: Optional[str] = field(default=None)
    """PEP ``error_type`` (``invalid_pop``, ``constraint_violation``, …)."""

    observed: bool = field(default=False)
    """Whether observe mode allowed this otherwise denied call to continue."""

    constraint_violated: Optional[str] = field(default=None)
    """Constraint field reported by the shared enforcement result."""

    verified_pop: Optional[bytes] = field(default=None, repr=False)
    """Verified proof bytes retained for receipt emission."""

    pop_auth_args: Optional[Dict[str, Any]] = field(default=None, repr=False)
    """Canonical arguments covered by the proof, retained for receipts."""

    @property
    def is_approval_required(self) -> bool:
        """``True`` when an approval gate fired and approvals must be supplied."""
        return self.jsonrpc_error_code == -32002

    def raise_if_denied(self) -> "MCPVerificationResult":
        """Raise :exc:`MCPAuthorizationError` if this result represents a denial.

        Returns *self* when the call is authorized, enabling fluent chaining::

            clean = verifier.verify("read_file", arguments).raise_if_denied().clean_arguments
        """
        if not self.allowed:
            raise MCPAuthorizationError(self)
        return self

    def to_jsonrpc_error(self) -> Dict[str, Any]:
        """Return a JSON-RPC 2.0 ``error`` object for this denial.

        Only meaningful when ``allowed`` is ``False``::

            return {"jsonrpc": "2.0", "id": req_id, "error": result.to_jsonrpc_error()}

        When ``request_hash`` is present (``-32002``), the hash is included in
        ``error.data`` so clients can pass it to the approval service directly.
        """
        error: Dict[str, Any] = {
            "code": self.jsonrpc_error_code or -32001,
            "message": self.denial_reason or "Authorization denied",
        }
        data: Dict[str, Any] = {}
        if self.request_hash:
            data["request_hash"] = self.request_hash
        if self.approval_metadata:
            if "got" in self.approval_metadata:
                data["got"] = self.approval_metadata["got"]
            if "need" in self.approval_metadata:
                data["need"] = self.approval_metadata["need"]
        if self.error_type:
            data["error_type"] = self.error_type
        if data:
            error["data"] = data
        return error


class MCPAuthorizationError(Exception):
    """Raised by :meth:`MCPVerificationResult.raise_if_denied` on a denial.

    Carries the full :class:`MCPVerificationResult` for structured error
    handling and JSON-RPC response construction.
    """

    def __init__(self, result: MCPVerificationResult) -> None:
        self.result = result
        super().__init__(result.denial_reason or "Authorization denied")

    @property
    def jsonrpc_error_code(self) -> int:
        """JSON-RPC 2.0 error code for this denial."""
        return self.result.jsonrpc_error_code or -32001

    def to_jsonrpc_error(self) -> Dict[str, Any]:
        """Return a JSON-RPC 2.0 ``error`` object for this denial."""
        return self.result.to_jsonrpc_error()


class MCPApprovalRequired(MCPAuthorizationError):
    """Server returned ``-32002``: an approval gate fired.

    Raised by :class:`~tenuo.mcp.client.SecureMCPClient` when a ``call_tool``
    response carries the ``-32002`` error code, allowing callers to handle
    approval-required flows with a typed ``except`` instead of string-matching::

        try:
            result = await client.call_tool("transfer", {"amount": 500})
        except MCPApprovalRequired as e:
            approvals = await collect_approvals(e.tool_name)
            result = await client.call_tool("transfer", {"amount": 500}, approvals=approvals)
    """

    def __init__(
        self,
        tool_name: str,
        message: str,
        *,
        result: Optional[MCPVerificationResult] = None,
        raw_error: Optional[Any] = None,
        request_hash: Optional[str] = None,
        got: Optional[int] = None,
        need: Optional[int] = None,
    ) -> None:
        self.tool_name = tool_name
        self.raw_error = raw_error
        self.request_hash = request_hash
        self.got = got
        self.need = need
        if result is not None:
            if request_hash and not result.request_hash:
                result = MCPVerificationResult(
                    allowed=result.allowed,
                    tool=result.tool,
                    clean_arguments=result.clean_arguments,
                    constraints=result.constraints,
                    warrant_id=result.warrant_id,
                    denial_reason=result.denial_reason,
                    jsonrpc_error_code=result.jsonrpc_error_code,
                    request_hash=request_hash,
                )
            super().__init__(result)
        else:
            _result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments={},
                constraints={},
                denial_reason=message,
                jsonrpc_error_code=-32002,
                request_hash=request_hash,
            )
            super().__init__(_result)


def _mcp_result_from_enforcement(
    enforcement: Any,
    *,
    tool_name: str,
    clean_arguments: Dict[str, Any],
    constraints: Dict[str, Any],
    warrant_id: Optional[str],
) -> MCPVerificationResult:
    """Map a shared PEP result onto the MCP JSON-RPC denial shape."""
    error_type = getattr(enforcement, "error_type", None) or ""
    meta = getattr(enforcement, "approval_metadata", None) or {}
    reason = getattr(enforcement, "denial_reason", None) or "Authorization denied"
    observed = bool(getattr(enforcement, "observed", False))
    allowed = bool(getattr(enforcement, "allowed", False))
    if error_type == "invalid_pop":
        reason = (
            f"Access denied: {reason} PoP covers the core's reading of the "
            "argument JSON, including null. Check that the client signs with "
            "the same key bound in the warrant and that the timestamp has "
            "not drifted beyond the PoP window."
        )
    elif error_type == "missing_signature":
        reason = (
            f"Access denied: {reason} Ensure the client sends a PoP signature "
            "in _meta.tenuo.signature."
        )
    if error_type in ("insufficient_approvals", "approval_required", "approval_gate_misconfigured"):
        return MCPVerificationResult(
            allowed=allowed,
            tool=tool_name,
            clean_arguments=clean_arguments,
            constraints=constraints,
            warrant_id=warrant_id,
            denial_reason=reason,
            # An observed call proceeds, so it carries no JSON-RPC error code:
            # callers branch on is_approval_required before checking allowed.
            jsonrpc_error_code=None if allowed else -32002,
            request_hash=meta.get("request_hash") or getattr(enforcement, "request_hash", None),
            approval_metadata=meta or None,
            error_type=error_type or None,
            observed=observed,
            constraint_violated=getattr(enforcement, "constraint_violated", None),
            verified_pop=getattr(enforcement, "verified_pop", None),
            pop_auth_args=getattr(enforcement, "pop_auth_args", None),
        )
    return MCPVerificationResult(
        allowed=allowed,
        tool=tool_name,
        clean_arguments=clean_arguments,
        constraints=constraints,
        warrant_id=warrant_id,
        denial_reason=reason,
        jsonrpc_error_code=None if allowed else -32001,
        error_type=error_type or None,
        observed=observed,
        constraint_violated=getattr(enforcement, "constraint_violated", None),
        verified_pop=getattr(enforcement, "verified_pop", None),
        pop_auth_args=getattr(enforcement, "pop_auth_args", None),
    )


# ---------------------------------------------------------------------------
# MCPVerifier
# ---------------------------------------------------------------------------


class MCPVerifier:
    """Server-side Tenuo warrant verifier for MCP tool calls.

    Framework-agnostic — works with fastmcp, the raw MCP SDK, or any server
    that receives tool call arguments as a plain Python dict.  Construct once
    at startup and reuse across every tool call.

    Basic setup (no extraction config):

        from tenuo_core import Authorizer, PublicKey
        from tenuo.mcp import MCPVerifier

        authorizer = Authorizer(
            trusted_roots=[PublicKey.from_bytes(bytes.fromhex(ISSUER_KEY_HEX))]
        )
        verifier = MCPVerifier(authorizer=authorizer)

    With extraction config (recommended — maps tool argument field names to
    warrant constraint names):

        from tenuo_core import Authorizer, CompiledMcpConfig, McpConfig, PublicKey

        authorizer = Authorizer(trusted_roots=[...])
        config = CompiledMcpConfig.compile(McpConfig.from_file("mcp-config.yaml"))
        verifier = MCPVerifier(authorizer=authorizer, config=config)

    fastmcp server example:

        @mcp.tool()
        async def read_file(path: str, **kwargs) -> str:
            clean = verifier.verify_or_raise("read_file", {"path": path, **kwargs})
            return open(clean["path"]).read()

    Approval-gate flow:

        result = verifier.verify("transfer", arguments)
        if result.is_approval_required:
            # Client re-submits approvals through the selected warrant carrier.
            return jsonrpc_error(-32002, result.denial_reason)
    """

    def __init__(
        self,
        authorizer: Any = None,
        config: Optional[Any] = None,
        require_warrant: bool = True,
        control_plane: Optional[Any] = None,
        nonce_store: Optional[Any] = None,
        runtime: Optional[Any] = None,
    ) -> None:
        """
        Args:
            authorizer: ``tenuo_core.Authorizer`` configured with trusted issuer
                public keys. Build one with
                ``Authorizer(trusted_roots=[issuer_public_key])``.
                Optional when ``runtime`` or ``Runtime.install()`` supplies one.
            runtime: Optional holder ``Runtime``. When set (or installed as the
                process default), inbound verify uses its authorizer unless
                ``authorizer`` is passed explicitly, and receipts land on it.
            config: Optional ``tenuo_core.CompiledMcpConfig`` for constraint
                extraction.  When provided, argument field names are mapped to
                warrant constraint names according to the YAML config (type
                coercion, defaults, and nested-path extraction all apply).
                Arguments no rule reads are checked as unknown fields under
                their dotted path, and a default the config applied is passed
                to the tool in ``clean_arguments``.
                When omitted, raw tool arguments are used directly as
                constraints — the field name must then match the warrant
                constraint name exactly.
            require_warrant: If ``True`` (default), calls without a warrant
                in ``_meta.tenuo`` or ``arguments._tenuo`` are denied with
                ``-32001``.  Set ``False``
                only in mixed deployments where some tool calls legitimately
                arrive without a Tenuo warrant (e.g., during gradual rollout).
            nonce_store: Optional ``tenuo.nonce.NonceStore`` for PoP replay
                prevention.  When provided (recommended for mutating tools),
                each PoP signature is checked against the store; exact replays
                within the store's TTL window are rejected.  Use
                ``enable_default_nonce_store()`` at startup or pass an explicit
                ``NonceStore(backend=RedisNonceBackend(...))`` for distributed
                deployments.
        """
        from tenuo._extension import require_extension
        require_extension("MCPVerifier")

        self._runtime = runtime
        if authorizer is None:
            from tenuo.runtime import get_runtime
            src = runtime or get_runtime()
            if src is not None:
                authorizer = src.authorizer()
        self._authorizer = authorizer
        self._config = config
        self._require_warrant = require_warrant
        if control_plane is None:
            from ..control_plane import get_or_create
            control_plane = get_or_create()
        self._control_plane = control_plane
        self._nonce_store = nonce_store

    @classmethod
    def local(cls, *, path=None, key=None, **kwargs):
        """Verify with reloaded local public trust and SRL files; no holder key required."""
        from ..local_cli.integrations import local_mcp_verifier

        return local_mcp_verifier(path=path, key=key, **kwargs)

    def verify(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]],
        meta: Any = None,
        input_schema: Optional[Mapping[str, Any]] = None,
        defaults: Optional[Mapping[str, Any]] = None,
    ) -> MCPVerificationResult:
        """Verify a tool call against the embedded Tenuo warrant.

        Extracts the warrant and PoP signature, verifies them, satisfies any
        approval gates, and checks all constraints.

        Authorization metadata is read from the ``tenuo`` key of the request
        ``_meta`` or, as a gateway-compatible fallback, the reserved
        ``arguments._tenuo`` key. Pass ``params.meta`` when your server
        framework exposes the full ``CallToolRequest`` (e.g. raw low-level
        handlers). If both carriers are present, they must be identical.

        This method never raises — all failures are returned as a denial result.

        Args:
            tool_name: The MCP tool name being called.
            arguments: Tool arguments dict.  ``None`` is treated as an empty
                dict. A repeated key in the original JSON is not visible here:
                the host has already parsed the object. Parse the raw message
                with :func:`tenuo.parse_strict_json` before calling ``verify``
                when that text is still available. The reserved ``_tenuo``
                carrier is removed before PoP verification, constraint
                extraction, and ``clean_arguments``.
            meta: The request's ``_meta``, as either a dict or the SDK's parsed
                model — 1.x supplies a model and 2.x a dict. It may carry a
                ``tenuo`` key with the warrant and PoP signature; when absent,
                the verifier checks ``arguments._tenuo``.

            input_schema: The tool's input JSON Schema, when the server will
                validate ``clean_arguments`` against it before running the
                tool. An argument whose JSON type differs from the schema is
                denied with ``-32602``, because lenient validation would
                convert it (``"off"`` to ``False``) after this check.
            defaults: The value the tool will use for each argument the call
                leaves out. When omitted, the defaults ``input_schema``
                declares are used. The default of an argument the warrant
                marks optional is checked as if the caller had sent it, so a
                call cannot run with a default the warrant refuses.

        Returns:
            :class:`MCPVerificationResult` with ``allowed=True`` on success,
            or ``allowed=False`` with ``denial_reason`` and
            ``jsonrpc_error_code`` on failure.
        """
        presented: List[Any] = []

        def _emit_and_return(
            result: MCPVerificationResult,
            chain_result: Any = None,
            latency_us: int = 0,
        ) -> MCPVerificationResult:
            try:
                setattr(result, "authorizer", self._authorizer)
                if presented:
                    setattr(result, "presented_chain", list(presented))
            except Exception:
                pass
            try:
                from tenuo.receipts import collect_enforcement_receipt

                collect_enforcement_receipt(
                    result, chain_result, runtime=self._runtime
                )
            except Exception:
                logger.warning("runtime receipt collection failed for '%s'", result.tool, exc_info=True)
            if self._control_plane:
                try:
                    self._control_plane.emit_for_enforcement(
                        result, chain_result=chain_result, latency_us=latency_us
                    )
                except Exception:
                    logger.warning("Control plane emission failed for '%s'; audit event lost", result.tool, exc_info=True)
            return result

        # Parsing failures are denials too, including audit emission. Do not
        # echo raw arguments or parser exception strings into logs/results.
        try:
            if arguments is not None and not isinstance(arguments, Mapping):
                raise ValueError("arguments must be an object")
            args = dict(arguments) if arguments is not None else {}
            missing_argument_envelope = object()
            argument_envelope = args.pop("_tenuo", missing_argument_envelope)
            snapshot = _capture_arguments(args)
            args = snapshot.execution_args
            pop_args = snapshot.pop_args
        except Exception as exc:
            error_type = "payload_too_large" if getattr(exc, "code", None) == "payload_too_large" else "invalid_arguments"
            return _emit_and_return(MCPVerificationResult(
                allowed=False, tool=tool_name, clean_arguments={}, constraints={},
                denial_reason="Argument payload exceeds limits" if error_type == "payload_too_large" else "Invalid tool arguments",
                jsonrpc_error_code=-32602, error_type=error_type,
            ))

        # ------------------------------------------------------------------
        # Step 1: resolve the Tenuo envelope from _meta or arguments._tenuo.
        # ------------------------------------------------------------------
        resolved_meta = _coerce_meta(meta)
        meta_present = resolved_meta is not None and "tenuo" in resolved_meta
        meta_envelope: Any = (
            resolved_meta["tenuo"]
            if resolved_meta is not None and "tenuo" in resolved_meta
            else None
        )
        # High-level tool signatures commonly declare
        # ``_tenuo: dict | None = None``. Treat that default as no argument
        # carrier while still removing the reserved key from tool arguments.
        argument_present = (
            argument_envelope is not missing_argument_envelope
            and argument_envelope is not None
        )

        if meta_present and not isinstance(meta_envelope, Mapping):
            # Preserve the historical meta-only behavior (malformed metadata
            # is treated as absent), but fail closed if a second carrier is
            # also present and therefore cannot agree with it.
            if argument_present:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments=dict(args),
                    constraints={},
                    denial_reason=(
                        "Conflicting Tenuo envelopes in params._meta.tenuo and "
                        "arguments._tenuo"
                    ),
                    jsonrpc_error_code=-32602,
                ))
            meta_present = False
            meta_envelope = None
        if argument_present and not isinstance(argument_envelope, Mapping):
            return _emit_and_return(MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=dict(args),
                constraints={},
                denial_reason="Invalid Tenuo envelope in arguments._tenuo",
                jsonrpc_error_code=-32602,
            ))

        meta_envelope_dict = dict(meta_envelope) if meta_present else None
        argument_envelope_dict = (
            dict(argument_envelope) if argument_present else None
        )
        if (
            meta_envelope_dict is not None
            and argument_envelope_dict is not None
            and meta_envelope_dict != argument_envelope_dict
        ):
            return _emit_and_return(MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=dict(args),
                constraints={},
                denial_reason=(
                    "Conflicting Tenuo envelopes in params._meta.tenuo and "
                    "arguments._tenuo"
                ),
                jsonrpc_error_code=-32602,
            ))

        tenuo_envelope: Dict[str, Any] = (
            meta_envelope_dict or argument_envelope_dict or {}
        )

        clean_arguments: Dict[str, Any]
        constraints: Dict[str, Any]
        warrant_b64: Optional[str]
        signature_b64: Optional[str]
        approvals_b64: List[str]

        raw_approvals = tenuo_envelope.get("approvals")
        if isinstance(raw_approvals, list) and len(raw_approvals) > MAX_APPROVALS_COUNT:
            return _emit_and_return(MCPVerificationResult(
                allowed=False, tool=tool_name, clean_arguments={}, constraints={},
                denial_reason=f"Too many approvals ({len(raw_approvals)}, limit {MAX_APPROVALS_COUNT})",
                jsonrpc_error_code=-32602, error_type="payload_too_large",
            ))
        if raw_approvals is not None and (
            not isinstance(raw_approvals, list) or any(not isinstance(item, str) for item in raw_approvals)
        ):
            return _emit_and_return(MCPVerificationResult(
                allowed=False, tool=tool_name, clean_arguments={}, constraints={},
                denial_reason="Malformed Tenuo envelope", jsonrpc_error_code=-32602,
                error_type="malformed_envelope",
            ))
        for field_name in ("warrant", "signature"):
            field_value = tenuo_envelope.get(field_name)
            if field_value is not None and not isinstance(field_value, str):
                return _emit_and_return(MCPVerificationResult(
                    allowed=False, tool=tool_name, clean_arguments={}, constraints={},
                    denial_reason="Malformed Tenuo envelope", jsonrpc_error_code=-32602,
                    error_type="malformed_envelope",
                ))
        # Retain the bounded wire list; do not copy before the count check.
        approvals_b64 = raw_approvals if raw_approvals is not None else []

        if self._config is not None:
            try:
                extraction = self._config.extract_constraints(tool_name, args)
            except Exception as exc:
                # ExtractionError — missing required field or unknown tool
                return _emit_and_return(MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments=dict(args),
                    constraints={},
                    denial_reason=str(exc),
                    jsonrpc_error_code=-32602,
                ))
            # Closed-world, like raw mode: arguments no rule reads are checked
            # as unknown fields, and the tool receives the config defaults
            # that were checked.
            try:
                clean_arguments, constraints = _closed_world_config_view(
                    self._config,
                    tool_name,
                    args,
                    dict(extraction.constraints),
                    list(extraction.defaulted_fields),
                )
            except Exception as exc:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments=dict(args),
                    constraints={},
                    denial_reason=str(exc),
                    jsonrpc_error_code=-32602,
                    error_type="invalid_arguments",
                ))

            # Note: PoP covers the raw wire args (pop_args), not the extracted
            # constraint view. That means every wire arg is covered by the
            # signature regardless of extraction mapping. The extraction is
            # only used for warrant-constraint matching.
            warrant_b64 = tenuo_envelope.get("warrant")
            signature_b64 = tenuo_envelope.get("signature")
        else:
            # Raw mode: arguments are the constraints.
            clean_arguments = dict(args)
            constraints = dict(args)
            warrant_b64 = tenuo_envelope.get("warrant")
            signature_b64 = tenuo_envelope.get("signature")

        if input_schema is not None:
            mismatched = argument_type_mismatches(input_schema, clean_arguments)
            if mismatched:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False, tool=tool_name, clean_arguments={}, constraints={},
                    denial_reason=(
                        "Argument type does not match the tool schema: "
                        + ", ".join(mismatched)
                    ),
                    jsonrpc_error_code=-32602, error_type="invalid_arguments",
                ))

        # Values the tool will use for arguments the call leaves out. The warrant
        # checks the ones it marks optional as if the caller had sent them.
        from .._defaults import extracted_defaults, schema_defaults

        tool_defaults = dict(schema_defaults(input_schema, args) if defaults is None else defaults)
        # The tool applies no default of its own to an argument it is handed,
        # and that includes a config default written into the call.
        tool_defaults = {k: v for k, v in tool_defaults.items() if k not in clean_arguments}
        if tool_defaults and self._config is not None:
            # The warrant names extracted fields, so each default is checked
            # under the field its argument is read into.
            tool_defaults = extracted_defaults(self._config, tool_name, tool_defaults)

        # ------------------------------------------------------------------
        # Step 2: handle missing warrant
        # ------------------------------------------------------------------
        if not warrant_b64:
            if self._require_warrant:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments=clean_arguments,
                    constraints=constraints,
                    denial_reason=(
                        "No warrant provided. Use SecureMCPClient(inject_warrant=True) "
                        "for _meta or inject_warrant='argument' for arguments._tenuo, "
                        "or pass params.meta with tenuo metadata into MCPVerifier.verify. "
                        "On FastMCP, register TenuoMiddleware(verifier) so _meta from the "
                        "wire request reaches the verifier (tool handlers alone do not "
                        "receive _meta)."
                    ),
                    jsonrpc_error_code=-32001,
                ))
            # require_warrant=False — unauthenticated call allowed by policy.
            logger.warning(
                "Unauthenticated MCP call allowed for '%s' (require_warrant=False). "
                "Set require_warrant=True once rollout is complete.",
                tool_name,
            )
            return _emit_and_return(MCPVerificationResult(
                allowed=True,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
            ))

        # ------------------------------------------------------------------
        # Step 2b: payload size limits (DoS prevention)
        # ------------------------------------------------------------------
        if warrant_b64 and len(warrant_b64) > MAX_WARRANT_B64_BYTES:
            return _emit_and_return(MCPVerificationResult(
                allowed=False, tool=tool_name,
                clean_arguments=clean_arguments, constraints=constraints,
                denial_reason=(
                    f"Warrant payload too large ({len(warrant_b64)} bytes, "
                    f"limit {MAX_WARRANT_B64_BYTES})"
                ),
                jsonrpc_error_code=-32602,
                error_type="payload_too_large",
            ))
        if signature_b64 and len(signature_b64) > MAX_SIGNATURE_B64_BYTES:
            return _emit_and_return(MCPVerificationResult(
                allowed=False, tool=tool_name,
                clean_arguments=clean_arguments, constraints=constraints,
                denial_reason=(
                    f"Signature payload too large ({len(signature_b64)} bytes, "
                    f"limit {MAX_SIGNATURE_B64_BYTES})"
                ),
                jsonrpc_error_code=-32602,
                error_type="payload_too_large",
            ))
        if len(approvals_b64) > MAX_APPROVALS_COUNT:
            return _emit_and_return(MCPVerificationResult(
                allowed=False, tool=tool_name,
                clean_arguments=clean_arguments, constraints=constraints,
                denial_reason=(
                    f"Too many approvals ({len(approvals_b64)}, "
                    f"limit {MAX_APPROVALS_COUNT})"
                ),
                jsonrpc_error_code=-32602,
                error_type="payload_too_large",
            ))
        for _ab64 in approvals_b64:
            if isinstance(_ab64, str) and len(_ab64) > MAX_APPROVAL_B64_BYTES:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False, tool=tool_name,
                    clean_arguments=clean_arguments, constraints=constraints,
                    denial_reason=(
                        f"Individual approval payload too large "
                        f"({len(_ab64)} bytes, limit {MAX_APPROVAL_B64_BYTES})"
                    ),
                    jsonrpc_error_code=-32602,
                    error_type="payload_too_large",
                ))

        # ------------------------------------------------------------------
        # Step 3–5: core reads the envelope. The older alphabet still decodes.
        # ------------------------------------------------------------------
        _chain_parents: Optional[List[Any]] = None
        try:
            from tenuo_core import decode_meta_chain

            stack_warrants = decode_meta_chain(warrant_b64)
            if len(stack_warrants) > 1:
                warrant = stack_warrants[-1]
                _chain_parents = stack_warrants[:-1]
            elif len(stack_warrants) == 1:
                warrant = stack_warrants[0]
            else:
                raise ValueError("Empty warrant stack")
        except Exception as exc:
            return _emit_and_return(MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                denial_reason=f"Malformed warrant: {exc}",
                jsonrpc_error_code=-32001,
                error_type="malformed_envelope",
            ))

        warrant_id: Optional[str] = getattr(warrant, "id", None)
        presented[:] = list(_chain_parents or []) + [warrant]
        constraints = constraint_view(constraints, tool_name, presented)

        pop_sig: Optional[bytes] = None
        if signature_b64:
            try:
                from tenuo_core import decode_meta_signature

                pop_sig = decode_meta_signature(signature_b64)
            except Exception as exc:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments=clean_arguments,
                    constraints=constraints,
                    warrant_id=warrant_id,
                    denial_reason=f"Malformed signature: {exc}",
                    jsonrpc_error_code=-32001,
                    error_type="invalid_pop",
                ))

        approvals: List[Any] = []
        for a_b64 in approvals_b64:
            try:
                from tenuo_core import decode_meta_approval

                approvals.append(decode_meta_approval(a_b64))
            except Exception as exc:
                return _emit_and_return(MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments=clean_arguments,
                    constraints=constraints,
                    warrant_id=warrant_id,
                    denial_reason=f"Malformed approval: {exc}",
                    jsonrpc_error_code=-32001,
                    error_type="malformed_envelope",
                ))

        # ------------------------------------------------------------------
        # Step 6: authorize through the shared inbound PEP
        # ------------------------------------------------------------------
        import time
        start_ns = time.perf_counter_ns()
        chain_result = None
        result: MCPVerificationResult

        from tenuo._enforcement import verify_inbound_call
        from tenuo.runtime import bind_runtime, get_runtime

        runtime = self._runtime or get_runtime()
        try:
            with bind_runtime(runtime):
                enforcement = verify_inbound_call(
                    tool_name=tool_name,
                    tool_args=pop_args,
                    warrant=warrant,
                    pop_signature=pop_sig,
                    authorizer=self._authorizer,
                    warrant_chain=_chain_parents or [],
                    approvals=approvals,
                    pop_args=pop_args,
                    constraint_args=constraints,
                    defaults=tool_defaults,
                )
            if not enforcement.allowed:
                result = _mcp_result_from_enforcement(
                    enforcement,
                    tool_name=tool_name,
                    clean_arguments=clean_arguments,
                    constraints=constraints,
                    warrant_id=warrant_id,
                )
                latency_us = (time.perf_counter_ns() - start_ns) // 1000
                return _emit_and_return(
                    result, chain_result=enforcement.chain_result, latency_us=latency_us
                )
            chain_result = enforcement.chain_result

            # ── Replay prevention ────────────────────────────────────────
            # Ed25519 PoP is deterministic, so an exact replay of the same
            # (key, tool, args, timestamp) triple produces the same bytes.
            # Reject duplicates within the nonce store's TTL window.
            _ns = self._nonce_store
            if _ns is None:
                from ..nonce import get_default_nonce_store as _get_ns
                _ns = _get_ns()
            replayed = True
            try:
                from ..nonce import _admit_verified_pop

                replayed = _ns is not None and pop_sig is not None and not _admit_verified_pop(_ns, pop_sig, self._authorizer)
            finally:
                # No action runs on replay denial or a nonce backend failure.
                # Release only this attempt's reservation so a fresh PoP can
                # retry the approval, and do not publish an abandoned key.
                if replayed and not enforcement.observed:
                    from ..consumption import _set_current_idempotency_key

                    _set_current_idempotency_key(None)
                    if enforcement.approval_reservation is not None:
                        enforcement.approval_reservation.release()

            if enforcement.observed:
                # Observe mode lets the call through; still report a replay
                # alongside the denial it would have added.
                if replayed:
                    logger.warning("OBSERVE: would deny %s (pop_replay)", tool_name)
                result = _mcp_result_from_enforcement(
                    enforcement,
                    tool_name=tool_name,
                    clean_arguments=clean_arguments,
                    constraints=constraints,
                    warrant_id=warrant_id,
                )
                latency_us = (time.perf_counter_ns() - start_ns) // 1000
                return _emit_and_return(result, chain_result=chain_result, latency_us=latency_us)

            if replayed:
                logger.warning(
                    "PoP replay rejected for '%s' (warrant=%s)",
                    tool_name,
                    warrant_id,
                )
                return _emit_and_return(
                    MCPVerificationResult(
                        allowed=False,
                        tool=tool_name,
                        clean_arguments=clean_arguments,
                        constraints=constraints,
                        warrant_id=warrant_id,
                        denial_reason=(
                            "PoP replay detected — this exact authorization token "
                            "was already consumed. Generate a new PoP with a fresh "
                            "timestamp for each tool call."
                        ),
                        jsonrpc_error_code=-32001,
                    ),
                    latency_us=(time.perf_counter_ns() - start_ns) // 1000,
                )

            logger.debug("MCP call authorized for '%s' (warrant=%s)", tool_name, warrant_id)
            result = MCPVerificationResult(
                allowed=True,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
            )
        except ApprovalGateTriggered as gate_exc:
            logger.info(
                "Approval required for '%s' (warrant=%s) — approvals required",
                tool_name,
                warrant_id,
            )
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                request_hash=gate_exc.request_hash or None,
                denial_reason=gate_exc.message,
                jsonrpc_error_code=-32002,
            )
        except ApprovalRequired as req_exc:
            req = req_exc.request
            logger.info(
                "Approval required for '%s' (warrant=%s) — approvals required",
                tool_name,
                warrant_id,
            )
            request_hash = getattr(req, "request_hash", None)
            hex_fn = getattr(request_hash, "hex", None)
            if callable(hex_fn):
                request_hash = hex_fn()
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                request_hash=request_hash or None,
                denial_reason=req.message or str(req_exc),
                jsonrpc_error_code=-32002,
            )
        except InsufficientApprovals as insuf_exc:
            # Multi-sig threshold not met — the warrant does authorise this tool
            # but not enough approval signatures were supplied.  Use -32002 (same
            # as ApprovalGateTriggered) so callers can build a single
            # retry-with-approval branch for both approval-gate and multi-sig
            # flows, rather than treating this as a flat access denial (-32001).
            _got = insuf_exc.details.get("received", 0) if hasattr(insuf_exc, "details") else 0
            _need = insuf_exc.details.get("required", 0) if hasattr(insuf_exc, "details") else 0
            logger.info(
                "Insufficient approvals for '%s' (warrant=%s): got %d, need %d",
                tool_name,
                warrant_id,
                _got,
                _need,
            )
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                denial_reason=(
                    f"Insufficient approvals for '{tool_name}': "
                    f"got {_got}, need {_need}. "
                    "Re-submit with additional approvals in _meta.tenuo.approvals."
                ),
                jsonrpc_error_code=-32002,
                approval_metadata={"got": _got, "need": _need},
            )
        except (InvalidApproval, ApprovalExpired) as approval_exc:
            logger.info(
                "MCP call denied for '%s' (warrant=%s): %s",
                tool_name,
                warrant_id,
                approval_exc,
            )
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                denial_reason=_access_denial_reason(approval_exc),
                jsonrpc_error_code=-32001,
            )
        except (
            ConstraintViolation,
            ExpiredError,
            MissingSignature,
            SignatureInvalid,
            SignatureMismatch,
            ToolNotAuthorized,
        ) as exc:
            logger.info(
                "MCP call denied for '%s' (warrant=%s): %s",
                tool_name,
                warrant_id,
                exc,
            )
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                denial_reason=_access_denial_reason(exc),
                jsonrpc_error_code=-32001,
            )
        except TenuoError as exc:
            logger.info(
                "MCP call denied for '%s' (warrant=%s): %s",
                tool_name,
                warrant_id,
                exc,
            )
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                denial_reason=_access_denial_reason(exc),
                jsonrpc_error_code=-32001,
            )
        except Exception as exc:
            logger.error(
                "Unexpected error during MCP verification for '%s': %s",
                tool_name,
                exc,
                exc_info=True,
            )
            result = MCPVerificationResult(
                allowed=False,
                tool=tool_name,
                clean_arguments=clean_arguments,
                constraints=constraints,
                warrant_id=warrant_id,
                denial_reason=f"Internal verification error: {exc}",
                jsonrpc_error_code=-32001,
            )

        latency_us = (time.perf_counter_ns() - start_ns) // 1000
        return _emit_and_return(result, chain_result=chain_result, latency_us=latency_us)

    @property
    def require_warrant(self) -> bool:
        """Whether calls without a Tenuo envelope are denied."""
        return self._require_warrant

    def verify_task_request(
        self,
        method: str,
        params: Any,
        *,
        bindings: Any,
    ) -> Any:
        """Authorize an MCP Tasks ``tasks/get``/``tasks/update``/``tasks/cancel``.

        *params* is the raw request params mapping, ``_meta`` included.
        *bindings* is the :class:`~tenuo.mcp.tasks.TaskBindingStore` the
        creating ``tools/call`` was recorded in. The decision is audited and
        receipted like a tool call, with the method as the tool name.

        With ``require_warrant=False``, a request without an envelope for a
        task that has no binding (created without a warrant) is allowed.
        Bound tasks always need their warrant.

        Never raises. Returns a :class:`~tenuo.mcp.tasks.TaskAccessResult`.
        """
        import time

        from .tasks import TaskAccessResult, verify_task_request

        start_ns = time.perf_counter_ns()
        if not isinstance(params, Mapping):
            params = {}
        task_id = params.get("taskId")
        meta = params.get("_meta")
        envelope_absent = not (isinstance(meta, Mapping) and "tenuo" in meta)
        if (
            not self._require_warrant
            and envelope_absent
            and isinstance(task_id, str)
            and bindings.get(task_id) is None
        ):
            logger.warning(
                "Unauthenticated MCP %s allowed for unbound task (require_warrant=False).",
                method,
            )
            result = TaskAccessResult(
                allowed=True, tool=method, task_id=task_id, arguments={"taskId": task_id}
            )
        else:
            result = verify_task_request(
                method,
                params,
                store=bindings,
                authorizer=self._authorizer,
                nonce_store=self._nonce_store,
            )

        try:
            setattr(result, "authorizer", self._authorizer)
        except Exception:
            pass
        try:
            from tenuo.receipts import collect_enforcement_receipt

            collect_enforcement_receipt(result, None, runtime=self._runtime)
        except Exception:
            logger.warning("runtime receipt collection failed for '%s'", method, exc_info=True)
        if self._control_plane:
            try:
                self._control_plane.emit_for_enforcement(
                    result, latency_us=(time.perf_counter_ns() - start_ns) // 1000
                )
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", method, exc_info=True)
        return result

    def verify_or_raise(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]],
        meta: Any = None,
    ) -> Dict[str, Any]:
        """Verify and return clean arguments, or raise on any denial.

        Convenience wrapper around ``verify(...).raise_if_denied().clean_arguments``.

        Args:
            tool_name: The MCP tool name.
            arguments: Tool arguments dict.
            meta: The request's ``_meta`` as a dict or the SDK's parsed model,
                when available.  See :meth:`verify` for extraction priority.

        Returns:
            Clean arguments dict if authorized.

        Raises:
            MCPAuthorizationError: If the call is not authorized.

        Example::

            @mcp.tool()
            async def read_file(path: str, **kwargs) -> str:
                clean = verifier.verify_or_raise("read_file", {"path": path, **kwargs})
                return open(clean["path"]).read()
        """
        return self.verify(tool_name, arguments, meta=meta).raise_if_denied().clean_arguments


# ---------------------------------------------------------------------------
# Standalone convenience function
# ---------------------------------------------------------------------------


def verify_mcp_call(
    tool_name: str,
    arguments: Optional[Dict[str, Any]],
    *,
    authorizer: Any = None,
    config: Optional[Any] = None,
    require_warrant: bool = True,
    meta: Any = None,
    control_plane: Optional[Any] = None,
    runtime: Optional[Any] = None,
) -> MCPVerificationResult:
    """Verify a single MCP tool call — convenience wrapper around :class:`MCPVerifier`.

    For servers that handle only a few tools, this avoids the boilerplate of
    constructing an ``MCPVerifier`` explicitly.  For high-throughput servers
    prefer constructing ``MCPVerifier`` once at startup and reusing it.

    Args:
        tool_name: The MCP tool name being called.
        arguments: Tool arguments dict.  ``None`` is treated as an empty dict.
        authorizer: ``tenuo_core.Authorizer`` configured with trusted issuer keys.
        config: Optional ``tenuo_core.CompiledMcpConfig`` for constraint extraction.
        require_warrant: If ``True`` (default), calls without a warrant are denied.
        meta: The request's ``_meta`` as a dict or the SDK's parsed model, when
            available.  See :meth:`MCPVerifier.verify` for extraction priority.

    Returns:
        :class:`MCPVerificationResult`.

    Example::

        from tenuo_core import Authorizer, PublicKey
        from tenuo.mcp import verify_mcp_call

        authorizer = Authorizer(
            trusted_roots=[PublicKey.from_bytes(bytes.fromhex(ISSUER_KEY_HEX))]
        )

        result = verify_mcp_call("read_file", arguments, authorizer=authorizer, meta=meta)
        result.raise_if_denied()
        return read_file(result.clean_arguments["path"])
    """
    return MCPVerifier(
        authorizer=authorizer,
        config=config,
        require_warrant=require_warrant,
        control_plane=control_plane,
        runtime=runtime,
    ).verify(tool_name, arguments, meta=meta)


__all__ = [
    "MCPVerificationResult",
    "MCPAuthorizationError",
    "MCPVerifier",
    "verify_mcp_call",
]
