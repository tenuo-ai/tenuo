"""Optional framework factories; imports happen only for the selected adapter."""


def _requested(held, arguments):
    """The arguments an approval request was made for.

    The SDK may normalise them before hashing the request (a whole-number float
    becomes an integer). A receipt for the held call commits to these, so it
    carries the same request hash as the approval request it belongs to.
    """
    requested = getattr(getattr(held, "request", None), "arguments", None)
    return requested if isinstance(requested, dict) else arguments


def local_langchain_tool(tool, *, path=None, warrant, key="agent", **kwargs):
    from contextvars import ContextVar

    from tenuo.approval import ApprovalRequired
    from tenuo.langchain import TenuoTool
    from .files import DocumentError
    from .runtime import LocalAuthority

    if {"bound_warrant", "trusted_roots", "warrant_chain"}.intersection(kwargs):
        raise DocumentError("a local tool loads its warrant, chain and trust from the workspace")
    authority = LocalAuthority(path=path, warrant=warrant, key=key)
    current = ContextVar("tenuo_local_langchain_snapshot")

    class LocalTool(TenuoTool):
        """TenuoTool whose warrant, key and trust are reloaded before each call."""

        def _enforcement_roots(self):
            return list(current.get().roots)

        def _check_authorization(self, arguments):
            with authority.scope(self.name, arguments) as snapshot:
                token = current.set(snapshot)
                try:
                    super()._check_authorization(arguments)
                except ApprovalRequired as held:
                    # Held with no one to approve it: the call does not run, so record that.
                    authority.record_refusal(snapshot, self.name, _requested(held, arguments), "approval_required")
                    raise
                finally:
                    current.reset(token)

        async def _acheck_authorization(self, arguments):
            with authority.scope(self.name, arguments) as snapshot:
                token = current.set(snapshot)
                try:
                    await super()._acheck_authorization(arguments)
                except ApprovalRequired as held:
                    authority.record_refusal(snapshot, self.name, _requested(held, arguments), "approval_required")
                    raise
                finally:
                    current.reset(token)

    return LocalTool(tool, **kwargs)


def local_mcp_client(*, path=None, warrant, key="agent", **kwargs):
    from tenuo.approval import ApprovalRequired
    from tenuo.mcp.client import SecureMCPClient
    from .files import DocumentError
    from .runtime import LocalAuthority

    injection = kwargs.setdefault("inject_warrant", True)
    if not (injection is True or injection == "argument"):
        raise DocumentError("a local MCP client always presents its warrant")
    authority = LocalAuthority(path=path, warrant=warrant, key=key)

    class LocalClient(SecureMCPClient):
        """SecureMCPClient whose warrant, key and trust are reloaded before each call."""

        async def call_tool(self, tool_name, arguments, warrant_context=True, inject_warrant=None, *args, **options):
            if not warrant_context or not (inject_warrant is None or inject_warrant is True or inject_warrant == "argument"):
                raise DocumentError("local MCP calls cannot disable warrant enforcement or presentation")
            with authority.scope(tool_name, arguments) as snapshot:
                try:
                    return await super().call_tool(tool_name, arguments, True, inject_warrant, *args, **options)
                except ApprovalRequired as held:
                    # Held with no one to approve it: the call was not sent, so record that.
                    authority.record_refusal(snapshot, tool_name, _requested(held, arguments), "approval_required")
                    raise

        def create_protected_tool(self, mcp_tool):
            # Route through call_tool so the workspace is reloaded for this path too.
            async def invoke(**arguments):
                approvals = arguments.pop("_approvals", None)
                return await self.call_tool(mcp_tool.name, arguments, approvals=approvals)

            invoke.__name__ = mcp_tool.name
            invoke.__doc__ = mcp_tool.description or mcp_tool.name
            return invoke

    return LocalClient(**kwargs)


def local_mcp_verifier(*, path=None, key=None, defer_receipts=False, **kwargs):
    from tenuo.mcp.server import MCPVerificationResult, MCPVerifier
    from .files import DocumentError
    from .runtime import LocalAuthority

    if kwargs.get("require_warrant", True) is not True or "authorizer" in kwargs or "runtime" in kwargs:
        raise DocumentError("local MCP verification requires warrants and independently loaded trust")
    authority = LocalAuthority(path=path, key=key, defer_receipts=defer_receipts)

    class LocalVerifier(MCPVerifier):
        """MCPVerifier that rebuilds its authorizer from the workspace before each call."""

        def verify(self, tool_name, arguments, *args, **options):
            try:
                with authority.scope() as snapshot:
                    current = MCPVerifier(authorizer=snapshot.authorizer, **kwargs)
                    return current.verify(tool_name, arguments, *args, **options)
            except Exception:
                return MCPVerificationResult(
                    allowed=False,
                    tool=tool_name,
                    clean_arguments={},
                    constraints={},
                    denial_reason="Local verification data unavailable; run tenuo doctor",
                    jsonrpc_error_code=-32001,
                    error_type="configuration_error",
                )

    verifier = LocalVerifier(authorizer=authority.snapshot().authorizer, **kwargs)
    # With defer_receipts, the caller writes pending receipts with this (it is thread-safe).
    verifier.flush_receipts = authority.flush
    return verifier
