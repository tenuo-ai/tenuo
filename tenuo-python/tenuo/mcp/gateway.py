"""
Put Tenuo in front of an MCP server you can't (or don't want to) change.

The gateway is an MCP proxy: clients connect to it, it forwards to the upstream
server, and tool names and schemas pass through unchanged. Every ``tools/call``
is verified by :class:`~tenuo.mcp.fastmcp_middleware.TenuoMiddleware` before it
is forwarded: the warrant chain must end at a trusted root, the caller must
prove it holds the leaf warrant, and the arguments must satisfy its
constraints. Nothing about the upstream is configured beyond its address, so
the same gateway fronts any server.

The gateway trusts roots, not agents. An agent's attenuated child warrants
verify because their chain ends at the root and can only narrow.

With ``receipts`` set, every decision made over presented authority (allowed
or refused) is signed with the gateway's own key and appended to a JSONL file
that ``tenuo receipt chain`` verifies. Calls with no warrant at all are
refused without a receipt, as everywhere in Tenuo.

Keep the upstream reachable only through the gateway (a private network or
loopback); otherwise callers can skip it.

Example::

    gateway = create_gateway(
        "http://grafana-mcp:8000/mcp",
        trusted_roots=[root_public_key],
        identity=HolderIdentity.load_or_create("gateway.key"),
        receipts="receipts.jsonl",
    )
    gateway.run(transport="http", host="0.0.0.0", port=8080, path="/mcp")

Or from the command line::

    tenuo mcp gateway http://grafana-mcp:8000/mcp --root <hex> \\
        --key gateway.key --receipts receipts.jsonl --listen 0.0.0.0:8080

With ``home`` (``--home``) the gateway reads trusted issuers and the signed
revocation list from a local workspace instead, rereading them on every call,
so ``tenuo trust add`` and ``tenuo revocations add`` take effect without a
restart.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from tenuo import Authorizer, PublicKey
from tenuo.identity import HolderIdentity
from tenuo.receipts import FileReceiptSink, deliver
from tenuo.runtime import Runtime

from .fastmcp_middleware import TenuoMiddleware
from .server import MCPVerifier

try:
    from fastmcp.server import create_proxy
except ImportError as exc:  # pragma: no cover - fastmcp_middleware raises first
    raise ImportError('tenuo.mcp.gateway requires FastMCP. Install with: pip install "tenuo[fastmcp]".') from exc

__all__ = ["create_gateway"]

logger = logging.getLogger(__name__)


def _request_meta(context: Any) -> Any:
    request_context = getattr(getattr(context, "fastmcp_context", None), "request_context", None)
    return getattr(request_context, "meta", None)


def _has_tenuo(meta: Any) -> bool:
    if isinstance(meta, dict):
        return "tenuo" in meta
    return "tenuo" in (getattr(meta, "model_extra", None) or {}) or hasattr(meta, "tenuo")


class _GatewayMiddleware(TenuoMiddleware):
    """``TenuoMiddleware`` that keeps the caller's authorization out of the upstream call.

    The proxy forwards the inbound request's ``_meta`` to the upstream. After a
    call is authorized, ``tenuo`` (the warrant chain and the holder's proof) is
    removed from it; every other key is forwarded as before. If it cannot be
    removed, the call is refused: the upstream must not receive it.

    The gateway always enforces. An application that embeds it and configures
    the SDK to observe, or to pass unwarranted calls through, does not change
    what the gateway forwards.
    """

    async def _before_forward(self) -> None:
        """Runs after a call is authorized and before it is forwarded."""

    async def on_call_tool(self, context: Any, call_next: Any) -> Any:
        from dataclasses import replace

        from tenuo.config import EnforcementMode, _config_context, get_config

        token = _config_context.set(replace(get_config(), mode=EnforcementMode.ENFORCE, allow_passthrough=False))
        try:
            return await self._enforced_call(context, call_next)
        finally:
            _config_context.reset(token)

    async def _enforced_call(self, context: Any, call_next: Any) -> Any:
        inbound = context

        async def forward(context: Any) -> Any:
            for candidate in (inbound, context):
                meta = _request_meta(candidate)
                if isinstance(meta, dict):
                    meta.pop("tenuo", None)
                else:
                    extra = getattr(meta, "model_extra", None)
                    if isinstance(extra, dict):
                        extra.pop("tenuo", None)
                if _has_tenuo(_request_meta(candidate)):
                    raise RuntimeError("tenuo gateway: could not remove authorization metadata before forwarding")
            await self._before_forward()
            return await call_next(context)

        return await super().on_call_tool(inbound, forward)


class _ReceiptFileMiddleware(_GatewayMiddleware):
    """Gateway middleware that also moves each call's signed receipts to a file.

    The Runtime signs receipts into an in-memory outbox. A write is attempted
    before an allowed call is forwarded, so the decision is normally on disk
    before the upstream can act on it, and again after every call for denials
    and for anything a previous write left behind. This is best effort, as for
    every receipt sink: a failed write never stops an authorized call. Only what
    the sink accepted is acknowledged, so a failed write is retried with the
    next call; a receipt still unwritten when the process exits is lost. Writing runs on
    a worker thread, one batch at a time, so slow storage does not stall other
    requests and two calls cannot write the same receipt.
    """

    def __init__(self, verifier: MCPVerifier, write_pending: Any) -> None:
        super().__init__(verifier)
        self._write_pending = write_pending

    @classmethod
    def for_file(cls, verifier: MCPVerifier, runtime: Runtime, sink: FileReceiptSink) -> "_ReceiptFileMiddleware":
        writing = threading.Lock()

        def write_pending() -> None:
            with writing:
                stored = 0
                for receipt in runtime.drain_receipts():
                    if not deliver(sink, receipt):
                        break
                    stored += 1
                runtime.acknowledge_receipts(stored)

        return cls(verifier, write_pending)

    async def _flush(self) -> None:
        # Shielded: a cancelled request must not abandon a batch half acknowledged.
        try:
            await asyncio.shield(asyncio.to_thread(self._write_pending))
        except Exception:
            # Best effort: a failed write must not stop an authorized call or hide its result.
            logger.warning("gateway receipt write failed; receipts stay pending", exc_info=True)

    async def _before_forward(self) -> None:
        await self._flush()

    async def _enforced_call(self, context: Any, call_next: Any) -> Any:
        try:
            return await super()._enforced_call(context, call_next)
        finally:
            await self._flush()


def create_gateway(
    upstream: Any,
    *,
    trusted_roots: Optional[Sequence[PublicKey]] = None,
    identity: Optional[HolderIdentity] = None,
    receipts: Union[str, Path, None] = None,
    config: Any = None,
    name: str = "tenuo-gateway",
    home: Union[str, Path, bool, None] = None,
    key: Optional[str] = None,
    nonce_store: Any = None,
) -> Any:
    """Return a FastMCP server that verifies every tool call, then forwards it to ``upstream``.

    Args:
        upstream: Anything FastMCP's ``create_proxy`` accepts: an MCP URL, a
            ``FastMCP`` instance, a client transport, or an ``mcpServers`` config.
        trusted_roots: Root public keys a warrant chain must end at.
        identity: The gateway's own key, used to sign receipts. Required with
            ``receipts``; use :meth:`HolderIdentity.load_or_create` so receipts
            keep one signer across restarts.
        receipts: Path of the JSONL file signed receipts are appended to.
        config: Optional ``CompiledMcpConfig`` mapping argument fields to
            constraint names (see :class:`MCPVerifier`).
        name: Server name shown to clients.
        home: A local workspace to read trusted issuers and revocations from,
            reread on every call: a path, or ``True`` for ``TENUO_HOME`` or
            ``~/.tenuo``. Use it instead of ``trusted_roots``.
        key: With ``home``, the name of a workspace key that signs receipts
            into the workspace's receipt file.
        nonce_store: A ``tenuo.nonce.NonceStore`` that refuses a request whose
            proof was already used. Without one, an identical signed request is
            accepted again until its proof expires. With one, two legitimate
            identical calls in the same 30-second window are refused too, so it
            is opt-in; use it in front of tools that change things.
    """
    if home is not None and home is not False:
        if trusted_roots is not None or identity is not None or receipts is not None:
            raise ValueError("with home, trust and receipts come from the workspace; pass key= to sign receipts")
        local = MCPVerifier.local(
            path=None if home is True else home,
            key=key,
            config=config,
            control_plane=False,
            nonce_store=nonce_store,
            # The gateway writes receipts itself, on a worker thread, before and after each call.
            defer_receipts=key is not None,
        )
        gateway = create_proxy(upstream, name=name)
        if key is not None:
            gateway.add_middleware(_ReceiptFileMiddleware(local, local.flush_receipts))
        else:
            gateway.add_middleware(_GatewayMiddleware(local))
        return gateway
    if key is not None:
        raise ValueError("key names a workspace key and needs home; use identity= otherwise")
    roots = list(trusted_roots or ())
    if not roots:
        raise ValueError("create_gateway needs at least one trusted root")
    if receipts is not None and identity is None:
        raise ValueError("receipts need the gateway's identity to sign them")

    runtime = None
    if receipts is not None and identity is not None:
        runtime = Runtime(identity, roots, receipts="collect")
    verifier = MCPVerifier(
        authorizer=Authorizer(trusted_roots=roots),
        config=config,
        runtime=runtime,
        control_plane=False,
        nonce_store=nonce_store,
    )
    if runtime is not None and receipts is not None:
        middleware: TenuoMiddleware = _ReceiptFileMiddleware.for_file(verifier, runtime, FileReceiptSink(receipts))
    else:
        middleware = _GatewayMiddleware(verifier)

    gateway = create_proxy(upstream, name=name)
    gateway.add_middleware(middleware)
    return gateway
