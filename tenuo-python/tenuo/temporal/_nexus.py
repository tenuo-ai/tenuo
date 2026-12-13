"""Tenuo helpers for Temporal Nexus operation authorization.

Nexus carries headers as strings, while the existing Tenuo Temporal activity
wire format uses raw bytes. This module keeps the cryptographic payload format
the same and adds a small Nexus-specific base64 envelope for transport across
Nexus operation headers.
"""

from __future__ import annotations

import base64
import dataclasses as _dataclasses
import functools
import hashlib
import inspect
import json
import logging
import time
from contextvars import ContextVar
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

from tenuo.temporal._constants import (
    TENUO_APPROVALS_HEADER,
    TENUO_ARG_KEYS_HEADER,
    TENUO_CHAIN_HEADER,
    TENUO_POP_HEADER,
)
from tenuo.temporal._dedup import _default_pop_dedup_store
from tenuo.temporal._headers import (
    _extract_key_id_from_headers,
    _extract_warrant_from_headers,
    _resolve_warrant_chain,
    _validate_chain_ends_with_warrant,
    tenuo_headers,
)
from tenuo.temporal._interceptors import _build_authorizer
from tenuo.temporal._pop import (
    _active_nexus_serialization_context,
    _is_nexus_lazy_value,
    _is_pydantic_model,
    _is_temporal_raw_value,
    _jsonable,
    _normalize_args_for_pop,
    _prepare_nexus_lazy_value,
    _unwrap_nexus_lazy_value,
    _unwrap_temporal_raw_value,
)
from tenuo.temporal._state import (
    _current_run_key,
    _store_lock,
    _workflow_config_store,
    _workflow_headers_store,
)
from tenuo.temporal.exceptions import (
    ChainValidationError,
    PopVerificationError,
    TemporalConstraintViolation,
    TenuoContextError,
)

logger = logging.getLogger("tenuo.temporal")

TENUO_NEXUS_HEADER_ENCODING = "x-tenuo-nexus-header-encoding"
TENUO_NEXUS_TOOL_HEADER = "x-tenuo-tool-name"
_TENUO_NEXUS_HEADER_ENCODING_V1 = "base64-v1"
_TENUO_NEXUS_WORKFLOW_ENVELOPE_VERSION = "tenuo-nexus-workflow-envelope/v1"
_UNSET = object()
_nexus_verified_ctx: ContextVar[Any] = ContextVar(
    "tenuo_nexus_verified_ctx",
    default=None,
)
_nexus_verified_request_id: ContextVar[Optional[str]] = ContextVar(
    "tenuo_nexus_verified_request_id",
    default=None,
)
_nexus_verified_warrant: ContextVar[Any] = ContextVar(
    "tenuo_nexus_verified_warrant",
    default=None,
)
_nexus_verified_tool_name: ContextVar[Optional[str]] = ContextVar(
    "tenuo_nexus_verified_tool_name",
    default=None,
)
_nexus_verified_args: ContextVar[Optional[Dict[str, Any]]] = ContextVar(
    "tenuo_nexus_verified_args",
    default=None,
)


class _NexusEndpointMismatch(TenuoContextError):
    """Raised when the handler context reports a different Nexus endpoint."""


@_dataclasses.dataclass(frozen=True)
class TenuoNexusWorkflowEnvelope:
    """Serializable Tenuo context for workflow-backed Nexus operations."""

    version: str
    headers: Dict[str, str]
    source_endpoint: Optional[str] = None
    source_service: Optional[str] = None
    source_operation: Optional[str] = None
    target_workflow_id: Optional[str] = None
    target_workflow_type: Optional[str] = None
    mode: str = "forwarded"


def nexus_tool_name(
    endpoint: str,
    operation: Any,
    *,
    service: Optional[str] = None,
) -> str:
    """Return the Tenuo tool name used for a Nexus operation."""
    op_name = _operation_name(operation)
    prefix = f"nexus:{endpoint}"
    if service:
        prefix = f"{prefix}:{service}"
    return f"{prefix}:{op_name}"


def nexus_input_args(input: Any) -> Dict[str, Any]:
    """Normalize a Nexus operation's single input into Tenuo argument fields.

    Dataclass, Pydantic model, and dict inputs expose their top-level fields
    as constraintable arguments. ``temporalio.common.RawValue`` and
    ``nexusrpc.LazyValue`` inputs (used by dynamic Nexus handlers) are
    decoded before field extraction. Other inputs are represented as
    ``{"input": value}``.
    """
    while _is_temporal_raw_value(input) or _is_nexus_lazy_value(input):
        if _is_nexus_lazy_value(input):
            input = _unwrap_nexus_lazy_value(input)
        else:
            input = _unwrap_temporal_raw_value(input)
    if _dataclasses.is_dataclass(input) and not isinstance(input, type):
        raw = {
            field.name: getattr(input, field.name)
            for field in _dataclasses.fields(input)
        }
    elif _is_pydantic_model(input):
        dumped = _jsonable(input, "input")
        raw = dict(dumped) if isinstance(dumped, Mapping) else {"input": dumped}
    elif isinstance(input, Mapping):
        raw = dict(input)
    else:
        raw = {"input": input}
    return _normalize_args_for_pop(raw)


def tenuo_nexus_headers(
    warrant: Any,
    key_id: str,
    signer: Any,
    *,
    endpoint: str,
    operation: Any,
    input: Any,
    service: Optional[str] = None,
    warrant_chain: Optional[List[Any]] = None,
    compress: bool = True,
    approvals: Optional[Sequence[Any]] = None,
    timestamp: Optional[int] = None,
) -> Dict[str, str]:
    """Create Nexus string headers carrying a Tenuo warrant and PoP.

    This low-level helper is useful for tests and advanced wiring. Workflow
    code usually wants :func:`tenuo_execute_nexus_operation` or
    :func:`tenuo_start_nexus_operation`, which resolve the signer from the
    active ``TenuoPluginConfig``.

    ``warrant_chain`` is root-first: the parents of ``warrant``, or the full
    chain ending with ``warrant``.
    """
    warrant, chain = _resolve_warrant_chain(warrant, warrant_chain, operation="tenuo_nexus_headers")
    raw_headers = tenuo_headers(warrant, key_id, compress=compress, warrant_chain=chain)

    tool_name = nexus_tool_name(endpoint, operation, service=service)
    args = nexus_input_args(input)
    raw_headers[TENUO_NEXUS_TOOL_HEADER] = tool_name.encode("utf-8")
    raw_headers[TENUO_ARG_KEYS_HEADER] = ",".join(args.keys()).encode("utf-8")
    ts = _workflow_timestamp() if timestamp is None else int(timestamp)
    pop_signature = warrant.sign(signer, tool_name, args, ts)
    raw_headers[TENUO_POP_HEADER] = base64.b64encode(bytes(pop_signature))
    if approvals:
        raw_headers[TENUO_APPROVALS_HEADER] = _encode_approvals_header(approvals)
    return _encode_nexus_headers(raw_headers)


async def tenuo_execute_nexus_operation(
    nexus_client: Any,
    operation: Any,
    input: Any,
    *,
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    warrant: Any = None,
    key_id: Optional[str] = None,
    warrant_chain: Optional[List[Any]] = None,
    compress: bool = True,
    approvals: Optional[Sequence[Any]] = None,
    output_type: Any = None,
    schedule_to_close_timeout: Any = None,
    cancellation_type: Any = None,
    headers: Optional[Mapping[str, str]] = None,
    summary: Optional[str] = None,
) -> Any:
    """Execute a Nexus operation with Tenuo authorization headers."""
    call_headers = _authorized_nexus_headers(
        nexus_client,
        operation,
        input,
        endpoint=endpoint,
        service=service,
        warrant=warrant,
        key_id=key_id,
        warrant_chain=warrant_chain,
        compress=compress,
        approvals=approvals,
        headers=headers,
    )
    kwargs = _nexus_operation_kwargs(
        output_type=output_type,
        schedule_to_close_timeout=schedule_to_close_timeout,
        cancellation_type=cancellation_type,
        headers=call_headers,
        summary=summary,
    )
    return await nexus_client.execute_operation(operation, input, **kwargs)


async def tenuo_start_nexus_operation(
    nexus_client: Any,
    operation: Any,
    input: Any,
    *,
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    warrant: Any = None,
    key_id: Optional[str] = None,
    warrant_chain: Optional[List[Any]] = None,
    compress: bool = True,
    approvals: Optional[Sequence[Any]] = None,
    output_type: Any = None,
    schedule_to_close_timeout: Any = None,
    cancellation_type: Any = None,
    headers: Optional[Mapping[str, str]] = None,
    summary: Optional[str] = None,
) -> Any:
    """Start a Nexus operation with Tenuo authorization headers."""
    call_headers = _authorized_nexus_headers(
        nexus_client,
        operation,
        input,
        endpoint=endpoint,
        service=service,
        warrant=warrant,
        key_id=key_id,
        warrant_chain=warrant_chain,
        compress=compress,
        approvals=approvals,
        headers=headers,
    )
    kwargs = _nexus_operation_kwargs(
        output_type=output_type,
        schedule_to_close_timeout=schedule_to_close_timeout,
        cancellation_type=cancellation_type,
        headers=call_headers,
        summary=summary,
    )
    return await nexus_client.start_operation(operation, input, **kwargs)


def verify_nexus_operation(
    ctx: Any,
    input: Any,
    config: Any,
    *,
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
    raise_nexus_error: bool = False,
) -> Any:
    """Verify Tenuo headers on a Nexus operation handler context.

    ``ctx`` may be a ``nexusrpc.handler.StartOperationContext``, a
    ``temporalio.nexus.WorkflowRunOperationContext``, a
    ``temporalio.nexus.TemporalNexusClient`` / ``temporalio.nexus.Info``
    (in ``temporalio>=1.38`` ``@temporal_operation`` handlers), or ``None``
    when ``TenuoNexusOperationInboundInterceptor`` or an active Temporal Nexus
    operation context is present.

    Returns the verified warrant. When ``raise_nexus_error=True``, failures are
    translated to a Nexus ``HandlerError`` with type ``UNAUTHORIZED``.
    """
    ctx = _resolve_nexus_ctx(ctx)
    ser_triplet = (
        endpoint or _ctx_endpoint(ctx),
        service or getattr(ctx, "service", None),
        _operation_name(operation)
        if operation is not None
        else getattr(ctx, "operation", None),
    )
    ser_token = _active_nexus_serialization_context.set(ser_triplet)
    try:
        request_id = getattr(ctx, "request_id", None)
        cached_request_id = _nexus_verified_request_id.get()
        cached_warrant = _nexus_verified_warrant.get()
        if (
            request_id is not None
            and cached_request_id == str(request_id)
            and cached_warrant is not None
        ):
            try:
                tool_name = _ctx_tool_name(ctx, endpoint, service, operation)
                args = nexus_input_args(input)
            except Exception as exc:
                if raise_nexus_error:
                    raise _as_nexus_unauthorized(exc) from exc
                raise
            if (
                _nexus_verified_tool_name.get() == tool_name
                and _nexus_verified_args.get() == args
            ):
                return cached_warrant
        try:
            return _verify_nexus_operation(
                ctx,
                input,
                config,
                endpoint=endpoint,
                service=service,
                operation=operation,
            )
        except Exception as exc:
            if raise_nexus_error:
                raise _as_nexus_unauthorized(exc) from exc
            raise
    finally:
        _active_nexus_serialization_context.reset(ser_token)


def tenuo_nexus_operation(
    config: Any,
    *,
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator that verifies a Nexus operation before handler code runs."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                ctx, input = _handler_ctx_and_input(args)
                if _is_nexus_lazy_value(input):
                    await _prepare_nexus_lazy_value(input)
                effective_op = operation or (
                    None
                    if _is_dynamic_nexus_operation(fn, input, args)
                    else fn
                )
                verify_nexus_operation(
                    ctx,
                    input,
                    config,
                    endpoint=endpoint,
                    service=service,
                    operation=effective_op,
                    raise_nexus_error=True,
                )
                return await fn(*args, **kwargs)

            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            if (
                len(args) == 1
                and not kwargs
                and not hasattr(args[0], "headers")
                and not _is_temporal_nexus_client(args[0])
            ):
                op_handler = fn(*args, **kwargs)
                if _is_nexus_operation_handler(op_handler):
                    return _wrap_nexus_operation_handler(
                        op_handler,
                        config,
                        endpoint=endpoint,
                        service=service,
                        operation=operation
                        or (
                            None
                            if _is_dynamic_nexus_operation(
                                fn, None, args, wrapper=sync_wrapper
                            )
                            else fn
                        ),
                    )
                return op_handler
            ctx, input = _handler_ctx_and_input(args)
            effective_op = operation or (
                None if _is_dynamic_nexus_operation(fn, input, args) else fn
            )
            verify_nexus_operation(
                ctx,
                input,
                config,
                endpoint=endpoint,
                service=service,
                operation=effective_op,
                raise_nexus_error=True,
            )
            return fn(*args, **kwargs)

        return sync_wrapper

    return decorator


def _is_nexus_operation_handler(obj: Any) -> bool:
    """Return ``True`` when *obj* is a ``nexusrpc.handler.OperationHandler``."""
    if obj is None:
        return False
    try:
        from nexusrpc.handler import OperationHandler  # type: ignore[import-not-found]

        if isinstance(obj, OperationHandler):
            return True
    except Exception:
        pass
    return callable(getattr(obj, "start", None)) and callable(
        getattr(obj, "cancel", None)
    )


def _wrap_nexus_operation_handler(
    op_handler: Any,
    config: Any,
    *,
    endpoint: Optional[str],
    service: Optional[str],
    operation: Optional[Any],
) -> Any:
    """Wrap an ``OperationHandler.start`` method with Tenuo verification."""
    if getattr(op_handler, "_tenuo_wrapped_start", False):
        return op_handler
    orig_start = op_handler.start
    wrapped_start = tenuo_nexus_operation(
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
    )(orig_start)
    setattr(op_handler, "start", wrapped_start)
    setattr(op_handler, "_tenuo_wrapped_start", True)
    return op_handler


def _is_dynamic_nexus_operation(
    fn: Any,
    input: Any,
    args: Sequence[Any] = (),
    *,
    wrapper: Any = None,
) -> bool:
    """Return ``True`` when *fn* or *input* represents a dynamic Nexus operation."""
    if _is_temporal_raw_value(input) or _is_nexus_lazy_value(input):
        return True
    try:
        from nexusrpc import _util as nexusrpc_util  # type: ignore[import-not-found]

        get_factory = getattr(nexusrpc_util, "get_operation_factory", None)
        is_dynamic = getattr(nexusrpc_util, "is_dynamic_operation_factory", None)
        if callable(get_factory) and callable(is_dynamic):
            for candidate in (fn, wrapper):
                if candidate is None:
                    continue
                factory = get_factory(candidate)
                if factory is not None and bool(is_dynamic(factory)):
                    return True
    except Exception:
        pass
    if getattr(fn, "__name__", None) == "start" and args and _is_nexus_operation_handler(args[0]):
        return True
    return False


def _is_temporal_nexus_client(obj: Any) -> bool:
    """Return ``True`` when *obj* is a ``TemporalNexusClient`` (or duck-typed equivalent)."""
    if obj is None or hasattr(obj, "headers"):
        return False
    try:
        from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

        client_cls = getattr(temporal_nexus, "TemporalNexusClient", None)
        if isinstance(client_cls, type) and isinstance(obj, client_cls):
            return True
    except Exception:
        pass
    return hasattr(obj, "client") and callable(getattr(obj, "start_workflow", None))


class _OverlayNexusContext:
    """Combines a backing ``StartOperationContext`` (with ``.headers``) and an overlay."""

    def __init__(self, base: Any, overlay: Any) -> None:
        self._base = base
        self._overlay = overlay

    @property
    def headers(self) -> Any:
        overlay_headers = getattr(self._overlay, "headers", None)
        if overlay_headers is not None:
            return overlay_headers
        return getattr(self._base, "headers", {})

    def __getattr__(self, name: str) -> Any:
        val = getattr(self._overlay, name, None)
        if val is not None:
            return val
        return getattr(self._base, name)


def _ambient_temporal_nexus_context() -> Any:
    """Return the active ``StartOperationContext`` from Temporal's Nexus runtime, if any."""
    try:
        from temporalio.nexus._operation_context import (  # type: ignore[import-not-found]
            _TemporalStartOperationContext,
        )

        tctx = _TemporalStartOperationContext.get()
        nexus_ctx = getattr(tctx, "nexus_context", None)
        if nexus_ctx is not None:
            return nexus_ctx
    except Exception:
        pass
    return None


def _resolve_nexus_ctx(ctx: Any) -> Any:
    """Resolve a Nexus operation context when the handler does not receive ``ctx`` directly.

    In ``temporalio>=1.38``, ``@temporal_operation`` handlers receive
    ``(self, client: TemporalNexusClient, input: InputT)`` instead of a
    ``StartOperationContext``. When ``ctx`` does not expose ``.headers``, this
    helper resolves the active ``StartOperationContext`` from
    ``TenuoNexusOperationInboundInterceptor`` or Temporal's Nexus operation
    runtime context.
    """
    if ctx is not None and hasattr(ctx, "headers"):
        return ctx

    base_ctx: Any = None
    verified_ctx = _nexus_verified_ctx.get()
    if verified_ctx is not None:
        ctx_req_id = getattr(ctx, "request_id", None) if ctx is not None else None
        verified_req_id = getattr(verified_ctx, "request_id", None)
        if ctx_req_id is None or str(ctx_req_id) == str(verified_req_id):
            base_ctx = verified_ctx

    if base_ctx is None:
        base_ctx = _ambient_temporal_nexus_context()

    if base_ctx is None:
        return ctx

    if ctx is None or _is_temporal_nexus_client(ctx):
        return base_ctx

    return _OverlayNexusContext(base_ctx, ctx)


def _handler_ctx_and_input(args: Sequence[Any]) -> tuple[Any, Any]:
    # Bound @temporal_operation in temporalio <= 1.37: (self, ctx, client, input)
    if (
        len(args) >= 4
        and hasattr(args[1], "headers")
        and _is_temporal_nexus_client(args[2])
    ):
        return args[1], args[3]
    # Bound @sync_operation / @workflow_run_operation: (self, ctx, input)
    if len(args) >= 3 and hasattr(args[1], "headers"):
        return args[1], args[2]
    # Function @temporal_operation in temporalio <= 1.37: (ctx, client, input)
    if (
        len(args) >= 3
        and hasattr(args[0], "headers")
        and _is_temporal_nexus_client(args[1])
    ):
        return args[0], args[2]
    # Function @sync_operation / @workflow_run_operation: (ctx, input)
    if len(args) >= 2 and hasattr(args[0], "headers"):
        return args[0], args[1]
    # Bound @temporal_operation in temporalio >= 1.38: (self, client, input)
    if len(args) >= 3 and _is_temporal_nexus_client(args[1]):
        resolved = _resolve_nexus_ctx(args[1])
        if hasattr(resolved, "headers"):
            return resolved, args[2]
        raise TenuoContextError(
            "tenuo_nexus_operation on a (self, client, input) @temporal_operation "
            "handler requires an active Temporal Nexus operation context or "
            "TenuoNexusOperationInboundInterceptor on the worker."
        )
    # Function @temporal_operation in temporalio >= 1.38: (client, input)
    if len(args) >= 2 and _is_temporal_nexus_client(args[0]):
        resolved = _resolve_nexus_ctx(args[0])
        if hasattr(resolved, "headers"):
            return resolved, args[1]
        raise TenuoContextError(
            "tenuo_nexus_operation on a (client, input) @temporal_operation "
            "handler requires an active Temporal Nexus operation context or "
            "TenuoNexusOperationInboundInterceptor on the worker."
        )
    raise TenuoContextError(
        "tenuo_nexus_operation expects a handler shaped as (ctx, input), "
        "(self, ctx, input), (self, ctx, client, input), or (self, client, input)."
    )


async def tenuo_nexus_signal_workflow(
    ctx: Any,
    input: Any,
    config: Any,
    handle: Any,
    signal: Any,
    arg: Any = _UNSET,
    *,
    args: Sequence[Any] = (),
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
    rpc_metadata: Optional[Mapping[str, Union[str, bytes]]] = None,
    rpc_timeout: Any = None,
) -> None:
    """Verify a Nexus request, then signal a Temporal workflow handle.

    Use this in sync Nexus router handlers that translate an authorized Nexus
    request into a Temporal signal. The warrant still authorizes the public
    Nexus operation/input; include the target workflow id, signal name, and
    signal payload fields in that input when they need policy constraints.
    """
    if _is_nexus_lazy_value(input):
        await _prepare_nexus_lazy_value(input)
    verify_nexus_operation(
        ctx,
        input,
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
        raise_nexus_error=True,
    )
    kwargs = _temporal_handle_kwargs(
        args=args,
        rpc_metadata=rpc_metadata or {},
        rpc_timeout=rpc_timeout,
    )
    if arg is _UNSET:
        await handle.signal(signal, **kwargs)
    else:
        await handle.signal(signal, arg, **kwargs)


async def tenuo_nexus_query_workflow(
    ctx: Any,
    input: Any,
    config: Any,
    handle: Any,
    query: Any,
    arg: Any = _UNSET,
    *,
    args: Sequence[Any] = (),
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
    result_type: Optional[type] = None,
    reject_condition: Any = None,
    rpc_metadata: Optional[Mapping[str, Union[str, bytes]]] = None,
    rpc_timeout: Any = None,
) -> Any:
    """Verify a Nexus request, then query a Temporal workflow handle."""
    if _is_nexus_lazy_value(input):
        await _prepare_nexus_lazy_value(input)
    verify_nexus_operation(
        ctx,
        input,
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
        raise_nexus_error=True,
    )
    kwargs = _temporal_handle_kwargs(
        args=args,
        result_type=result_type,
        reject_condition=reject_condition,
        rpc_metadata=rpc_metadata or {},
        rpc_timeout=rpc_timeout,
    )
    if arg is _UNSET:
        return await handle.query(query, **kwargs)
    return await handle.query(query, arg, **kwargs)


async def tenuo_nexus_execute_update(
    ctx: Any,
    input: Any,
    config: Any,
    handle: Any,
    update: Any,
    arg: Any = _UNSET,
    *,
    args: Sequence[Any] = (),
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
    id: Optional[str] = None,
    result_type: Optional[type] = None,
    rpc_metadata: Optional[Mapping[str, Union[str, bytes]]] = None,
    rpc_timeout: Any = None,
) -> Any:
    """Verify a Nexus request, then execute a Temporal workflow update."""
    if _is_nexus_lazy_value(input):
        await _prepare_nexus_lazy_value(input)
    verify_nexus_operation(
        ctx,
        input,
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
        raise_nexus_error=True,
    )
    kwargs = _temporal_handle_kwargs(
        args=args,
        id=id,
        result_type=result_type,
        rpc_metadata=rpc_metadata or {},
        rpc_timeout=rpc_timeout,
    )
    if arg is _UNSET:
        return await handle.execute_update(update, **kwargs)
    return await handle.execute_update(update, arg, **kwargs)


async def tenuo_nexus_start_update(
    ctx: Any,
    input: Any,
    config: Any,
    handle: Any,
    update: Any,
    arg: Any = _UNSET,
    *,
    wait_for_stage: Any,
    args: Sequence[Any] = (),
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
    id: Optional[str] = None,
    result_type: Optional[type] = None,
    rpc_metadata: Optional[Mapping[str, Union[str, bytes]]] = None,
    rpc_timeout: Any = None,
) -> Any:
    """Verify a Nexus request, then start a Temporal workflow update."""
    if _is_nexus_lazy_value(input):
        await _prepare_nexus_lazy_value(input)
    verify_nexus_operation(
        ctx,
        input,
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
        raise_nexus_error=True,
    )
    kwargs = _temporal_handle_kwargs(
        wait_for_stage=wait_for_stage,
        args=args,
        id=id,
        result_type=result_type,
        rpc_metadata=rpc_metadata or {},
        rpc_timeout=rpc_timeout,
    )
    if arg is _UNSET:
        return await handle.start_update(update, **kwargs)
    return await handle.start_update(update, arg, **kwargs)


def tenuo_forward_nexus_authority(
    ctx: Any,
    input: Any,
    config: Any,
    *,
    workflow_id: Optional[str] = None,
    workflow_type: Optional[str] = None,
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
) -> TenuoNexusWorkflowEnvelope:
    """Create a workflow envelope by forwarding verified Nexus authority.

    This is the explicit escape hatch: the backing workflow receives the same
    warrant/key context that authorized the Nexus operation. If that workflow
    later calls protected activities, its worker config must be able to resolve
    the forwarded ``key_id`` for PoP signing.
    """
    if not workflow_id:
        raise TenuoContextError(
            "tenuo_forward_nexus_authority requires workflow_id= to bind the "
            "envelope to one backing workflow."
        )
    ctx = _resolve_nexus_ctx(ctx)
    verify_nexus_operation(
        ctx,
        input,
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
    )
    raw_headers = _decode_nexus_headers(getattr(ctx, "headers", {}) or {})
    return _workflow_envelope_from_raw_headers(
        raw_headers,
        ctx=ctx,
        workflow_id=workflow_id,
        workflow_type=workflow_type,
        endpoint=endpoint,
        service=service,
        operation=operation,
        mode="forwarded",
    )


def tenuo_create_nexus_workflow_envelope(
    warrant: Any,
    key_id: str,
    *,
    workflow_id: Optional[str] = None,
    workflow_type: Optional[str] = None,
    warrant_chain: Optional[List[Any]] = None,
    compress: bool = True,
    source_ctx: Any = None,
    source_endpoint: Optional[str] = None,
    source_service: Optional[str] = None,
    source_operation: Optional[Any] = None,
) -> TenuoNexusWorkflowEnvelope:
    """Create a workflow envelope for handler-minted or attenuated authority.

    Prefer ``tenuo_start_nexus_workflow`` when the handler namespace client has
    ``TenuoClientInterceptor`` installed. Use this explicit envelope path for
    manual transports, migration, or workflows that intentionally want
    bootstrap data visible in ordinary workflow input.
    """
    if not workflow_id:
        raise TenuoContextError(
            "tenuo_create_nexus_workflow_envelope requires workflow_id= to bind "
            "the envelope to one backing workflow."
        )
    raw_headers = _workflow_headers_for_warrant(
        warrant,
        key_id,
        warrant_chain,
        compress=compress,
        operation="tenuo_create_nexus_workflow_envelope",
    )
    return _workflow_envelope_from_raw_headers(
        raw_headers,
        ctx=source_ctx,
        workflow_id=workflow_id,
        workflow_type=workflow_type,
        endpoint=source_endpoint,
        service=source_service,
        operation=source_operation,
        mode="minted",
    )


async def tenuo_start_nexus_workflow(
    ctx: Any,
    input: Any,
    config: Any,
    client_interceptor: Any,
    workflow_run_fn: Any,
    workflow_input: Any = _UNSET,
    *,
    workflow_id: str,
    workflow_warrant: Any,
    workflow_key_id: str,
    workflow_warrant_chain: Optional[List[Any]] = None,
    endpoint: Optional[str] = None,
    service: Optional[str] = None,
    operation: Optional[Any] = None,
    compress: bool = True,
    **start_workflow_kwargs: Any,
) -> Any:
    """Verify a Nexus request, then start a backing workflow with Tenuo headers.

    This is the ambient workflow-backed Nexus path for handler-minted or
    attenuated authority. It avoids placing authority in ordinary workflow
    input: the handler verifies the incoming Nexus operation, binds a workflow
    warrant to the exact backing ``workflow_id`` through
    ``TenuoClientInterceptor.set_headers_for_workflow()``, then starts the
    workflow through the normal Temporal Nexus context.
    """
    if not workflow_id:
        raise TenuoContextError(
            "tenuo_start_nexus_workflow requires workflow_id= to bind Tenuo "
            "headers to one backing workflow start."
        )
    if "id" in start_workflow_kwargs:
        raise ValueError(
            "Pass workflow_id via tenuo_start_nexus_workflow(..., workflow_id=...). "
            "Do not also pass id= in start_workflow_kwargs."
        )
    if workflow_warrant is None:
        raise TenuoContextError("tenuo_start_nexus_workflow requires workflow_warrant=.")
    if not workflow_key_id:
        raise TenuoContextError("tenuo_start_nexus_workflow requires workflow_key_id=.")
    if not hasattr(client_interceptor, "set_headers_for_workflow"):
        raise TenuoContextError(
            "tenuo_start_nexus_workflow requires a TenuoClientInterceptor "
            "installed on the handler namespace client."
        )

    if _is_nexus_lazy_value(input):
        await _prepare_nexus_lazy_value(input)
    verify_nexus_operation(
        ctx,
        input,
        config,
        endpoint=endpoint,
        service=service,
        operation=operation,
        raise_nexus_error=True,
    )
    workflow_headers = _workflow_headers_for_warrant(
        workflow_warrant,
        workflow_key_id,
        workflow_warrant_chain,
        compress=compress,
        operation="tenuo_start_nexus_workflow",
    )
    header_token = client_interceptor.set_headers_for_workflow(
        workflow_id,
        workflow_headers,
    )
    try:
        if workflow_input is _UNSET:
            result = await ctx.start_workflow(
                workflow_run_fn,
                id=workflow_id,
                **start_workflow_kwargs,
            )
        else:
            result = await ctx.start_workflow(
                workflow_run_fn,
                workflow_input,
                id=workflow_id,
                **start_workflow_kwargs,
            )
    except Exception:
        discard = getattr(
            client_interceptor,
            "discard_headers_for_workflow_if_match",
            None,
        )
        if callable(discard):
            discard(workflow_id, workflow_headers, header_token)
        raise
    still_pending = getattr(client_interceptor, "pending_headers_match", None)
    if callable(still_pending) and still_pending(
        workflow_id,
        workflow_headers,
        header_token,
    ):
        discard = getattr(
            client_interceptor,
            "discard_headers_for_workflow_if_match",
            None,
        )
        if callable(discard):
            discard(workflow_id, workflow_headers, header_token)
        raise TenuoContextError(
            "TenuoClientInterceptor did not consume pending headers for "
            f"workflow_id={workflow_id!r}. Pass the interceptor instance "
            "installed on the handler namespace Client, not a new instance."
        )
    return result


def tenuo_bootstrap_nexus_workflow(envelope: Any) -> None:
    """Install a Nexus workflow envelope into the current Temporal workflow.

    Call this at the start of a workflow-backed Nexus workflow before calling
    ``current_warrant()``, ``current_key_id()``, or ``tenuo_execute_activity()``.
    The worker still needs ``TenuoWorkerInterceptor`` so the run-scoped config
    is present for outbound PoP signing.
    """
    try:
        _bootstrap_nexus_workflow(envelope)
    except Exception as exc:
        _raise_bootstrap_error(exc)


def _bootstrap_nexus_workflow(envelope: Any) -> None:
    env = _coerce_workflow_envelope(envelope)
    if env.version != _TENUO_NEXUS_WORKFLOW_ENVELOPE_VERSION:
        raise TenuoContextError(
            f"Unsupported Tenuo Nexus workflow envelope version: {env.version!r}"
        )
    try:
        from temporalio import workflow  # type: ignore[import-not-found]

        info = workflow.info()
        workflow_id = getattr(info, "workflow_id", None)
        workflow_type = getattr(info, "workflow_type", None)
    except Exception as exc:
        raise TenuoContextError(
            "tenuo_bootstrap_nexus_workflow requires an active Temporal workflow context."
        ) from exc

    if env.target_workflow_id and workflow_id != env.target_workflow_id:
        raise TenuoContextError(
            "Tenuo Nexus workflow envelope target_workflow_id mismatch: "
            f"expected {env.target_workflow_id!r}, got {workflow_id!r}."
        )
    if env.target_workflow_type and workflow_type != env.target_workflow_type:
        raise TenuoContextError(
            "Tenuo Nexus workflow envelope target_workflow_type mismatch: "
            f"expected {env.target_workflow_type!r}, got {workflow_type!r}."
        )

    run_key = _current_run_key()
    raw_headers = _decode_nexus_headers(env.headers)
    warrant = _extract_warrant_from_headers(raw_headers)
    key_id = _extract_key_id_from_headers(raw_headers)
    if warrant is None or key_id is None:
        raise TenuoContextError(
            "Tenuo Nexus workflow envelope is missing warrant or key_id headers."
        )

    chain = [warrant]
    chain_header = raw_headers.get(TENUO_CHAIN_HEADER)
    if chain_header:
        try:
            from tenuo_core import decode_warrant_stack_base64

            chain = list(decode_warrant_stack_base64(chain_header.decode("utf-8")))
            _validate_chain_ends_with_warrant(
                chain,
                warrant,
                operation="tenuo_bootstrap_nexus_workflow",
            )
        except Exception as exc:
            raise ChainValidationError(
                reason=f"Invalid Nexus workflow envelope chain header: {exc}",
                depth=0,
            ) from exc

    with _store_lock:
        config = _workflow_config_store.get(run_key)
    if config is None:
        raise TenuoContextError(
            "tenuo_bootstrap_nexus_workflow requires TenuoWorkerInterceptor on "
            "the backing workflow worker."
        )
    _validate_envelope_key_holder(config, key_id, warrant)

    try:
        from tenuo_core import Authorizer

        revocation_list = config._last_good_revocation_list or config.revocation_list
        authorizer = _build_authorizer(
            Authorizer,
            config.trusted_roots,
            config,
            revocation_list=revocation_list,
        )
        authorizer.verify_chain(chain)
    except Exception as exc:
        raise TenuoContextError(
            f"Tenuo Nexus workflow envelope authorization failed: {exc}"
        ) from exc

    with _store_lock:
        _workflow_headers_store[run_key] = raw_headers


def _validate_envelope_key_holder(config: Any, key_id: str, warrant: Any) -> None:
    resolver = getattr(config, "key_resolver", None)
    if resolver is None:
        raise TenuoContextError(
            "tenuo_bootstrap_nexus_workflow requires TenuoPluginConfig.key_resolver "
            "to bind the envelope key_id to the warrant holder."
        )
    try:
        signer = resolver.resolve_sync(key_id)
        signer_public = getattr(signer, "public_key", None)
        warrant_holder = getattr(warrant, "holder_key", None) or getattr(
            warrant, "authorized_holder", None
        )
        if signer_public is None or warrant_holder is None:
            raise TenuoContextError(
                "Cannot compare envelope key_id with warrant holder."
            )
        if signer_public.to_bytes() != warrant_holder.to_bytes():
            raise TenuoContextError(
                "Tenuo Nexus workflow envelope key_id does not resolve to the "
                "warrant holder key."
            )
    except TenuoContextError:
        raise
    except Exception as exc:
        raise TenuoContextError(
            f"Failed to resolve Nexus workflow envelope key_id {key_id!r}: {exc}"
        ) from exc


def _raise_bootstrap_error(exc: Exception) -> None:
    try:
        from temporalio import workflow  # type: ignore[import-not-found]

        if not workflow.in_workflow():
            raise exc
        from tenuo.temporal.exceptions import _build_non_retryable_application_error

        raise _build_non_retryable_application_error(exc) from exc
    except ImportError:
        raise exc


def _authorized_nexus_headers(
    nexus_client: Any,
    operation: Any,
    input: Any,
    *,
    endpoint: Optional[str],
    service: Optional[str],
    warrant: Any,
    key_id: Optional[str],
    warrant_chain: Optional[List[Any]],
    compress: bool,
    approvals: Optional[Sequence[Any]],
    headers: Optional[Mapping[str, str]],
) -> Dict[str, str]:
    endpoint_name = endpoint or getattr(nexus_client, "endpoint", None)
    if not endpoint_name:
        raise TenuoContextError(
            "tenuo_execute_nexus_operation requires endpoint= when it cannot "
            "be read from the Nexus client."
        )
    service_name = service or getattr(nexus_client, "service_name", None)
    existing_headers = dict(headers or {})
    for header_name in existing_headers:
        if header_name.casefold().startswith("x-tenuo-"):
            raise TenuoContextError(
                f"Nexus headers already include reserved Tenuo header {header_name!r}."
            )

    resolved_warrant, resolved_key_id, chain, signer = _resolve_workflow_nexus_authority(
        warrant=warrant,
        key_id=key_id,
        warrant_chain=warrant_chain,
    )
    timestamp = _workflow_timestamp()
    tenuo = tenuo_nexus_headers(
        resolved_warrant,
        resolved_key_id,
        signer,
        endpoint=endpoint_name,
        service=service_name,
        operation=operation,
        input=input,
        warrant_chain=chain,
        compress=compress,
        approvals=approvals,
        timestamp=timestamp,
    )
    existing_headers.update(tenuo)
    return existing_headers


def _resolve_workflow_nexus_authority(
    *,
    warrant: Any,
    key_id: Optional[str],
    warrant_chain: Optional[List[Any]],
) -> tuple[Any, str, List[Any], Any]:
    run_key = _current_run_key()
    with _store_lock:
        raw_current = dict(_workflow_headers_store.get(run_key, {}))
        config = _workflow_config_store.get(run_key)
    if config is None or config.key_resolver is None:
        raise TenuoContextError(
            "tenuo_execute_nexus_operation requires TenuoPluginConfig with "
            "key_resolver in the active workflow context."
        )

    if (warrant is None) != (key_id is None):
        raise TenuoContextError(
            "tenuo_execute_nexus_operation: warrant and key_id must be provided together."
        )
    if warrant is None:
        warrant = _extract_warrant_from_headers(raw_current)
        if warrant is None:
            raise TenuoContextError("No Tenuo warrant in workflow context")
        key_id = _extract_key_id_from_headers(raw_current)
        if key_id is None:
            raise TenuoContextError("No key_id found in workflow context")

    assert key_id is not None
    if warrant_chain is not None:
        warrant, chain = _resolve_warrant_chain(
            warrant,
            warrant_chain,
            operation="tenuo_execute_nexus_operation",
        )
    elif getattr(warrant, "parent_hash", None) is None:
        chain = [warrant]
    else:
        encoded_current = raw_current.get(TENUO_CHAIN_HEADER)
        if encoded_current:
            from tenuo_core import decode_warrant_stack_base64

            chain = list(decode_warrant_stack_base64(encoded_current.decode("utf-8")))
        else:
            current = _extract_warrant_from_headers(raw_current)
            if current is None or getattr(current, "parent_hash", None) is not None:
                # Without the workflow chain header there is no path back to a
                # trusted root; fail closed instead of sending a rootless chain.
                raise TenuoContextError(
                    "tenuo_execute_nexus_operation: delegated warrant requires "
                    f"the {TENUO_CHAIN_HEADER} header in workflow context, or "
                    "pass warrant_chain= explicitly."
                )
            chain = [current]
        # The workflow chain already ends with the workflow warrant; only
        # extend it when a further-attenuated warrant was passed explicitly.
        if not chain or chain[-1].to_bytes() != warrant.to_bytes():
            chain.append(warrant)
    _validate_chain_ends_with_warrant(
        chain,
        warrant,
        operation="tenuo_execute_nexus_operation",
    )

    try:
        signer = config.key_resolver.resolve_sync(key_id)
    except Exception as exc:
        raise TenuoContextError(
            f"tenuo_execute_nexus_operation: failed to resolve key {key_id!r}: {exc}"
        ) from exc
    return warrant, key_id, chain, signer


def _workflow_timestamp() -> int:
    try:
        from temporalio import workflow  # type: ignore[import-not-found]

        return int(workflow.now().timestamp())
    except Exception:
        return int(time.time())


def _nexus_operation_kwargs(**kwargs: Any) -> Dict[str, Any]:
    return {k: v for k, v in kwargs.items() if v is not None}


def _temporal_handle_kwargs(**kwargs: Any) -> Dict[str, Any]:
    return {k: v for k, v in kwargs.items() if v is not None}


def _encode_approvals_header(approvals: Sequence[Any]) -> bytes:
    encoded = json.dumps(
        [base64.b64encode(approval.to_bytes()).decode("ascii") for approval in approvals]
    )
    return encoded.encode("utf-8")


def _decode_approvals_header(headers: Mapping[str, bytes]) -> Optional[List[Any]]:
    raw = headers.get(TENUO_APPROVALS_HEADER)
    if not raw:
        return None
    try:
        from tenuo_core import SignedApproval as CoreSignedApproval

        approvals_list = json.loads(raw.decode("utf-8"))
        return [
            CoreSignedApproval.from_bytes(base64.b64decode(item))
            for item in approvals_list
        ]
    except Exception as exc:
        from tenuo.exceptions import InvalidApproval

        raise InvalidApproval(f"Malformed x-tenuo-approvals header: {exc}") from exc


def _check_nexus_pop_replay(
    config: Any,
    ctx: Any,
    pop_bytes: bytes,
    tool_name: str,
) -> None:
    if not getattr(config, "nexus_pop_replay_protection", False):
        return
    store = getattr(config, "pop_dedup_store", None) or _default_pop_dedup_store
    owner_method = getattr(store, "check_pop_replay_for_owner", None)
    if not callable(owner_method):
        raise TenuoContextError(
            "Nexus PoP replay protection requires pop_dedup_store to implement "
            "check_pop_replay_for_owner(dedup_key, owner_id, now, ttl_seconds, ...)."
        )
    owner_id = _nexus_replay_owner_id(ctx)
    dedup_key = f"nexus-pop:{hashlib.sha256(pop_bytes).hexdigest()}"
    now = time.time()
    from tenuo_core import Warrant

    owner_method(
        dedup_key,
        owner_id,
        now,
        float(Warrant.dedup_ttl_secs()),
        activity_name=tool_name,
    )


def _ctx_request_id(ctx: Any) -> str:
    request_id = getattr(ctx, "request_id", None)
    if not request_id and ctx is None:
        try:
            from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

            request_id = getattr(temporal_nexus.info(), "request_id", None)
        except Exception:
            request_id = None
    if not request_id:
        raise TenuoContextError(
            "verify_nexus_operation requires ctx.request_id for request-scoped "
            "PoP replay protection."
        )
    return str(request_id)


def _nexus_replay_owner_id(ctx: Any) -> str:
    """Identify one permitted redelivery of a Nexus PoP signature.

    Temporal redelivery keeps the same request id on the same handler
    namespace and task queue. A captured PoP reused on a different
    namespace or task queue is a different owner and is treated as replay.
    """
    return "\x1f".join(
        (_ctx_namespace(ctx), _ctx_task_queue(ctx), _ctx_request_id(ctx))
    )


def _ctx_namespace(ctx: Any) -> str:
    value = getattr(ctx, "namespace", None)
    if value:
        return str(value)
    try:
        from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

        info = temporal_nexus.info()
        namespace = getattr(info, "namespace", None)
        if namespace:
            return str(namespace)
    except Exception:
        pass
    try:
        from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

        client = temporal_nexus.client()
        namespace = getattr(client, "namespace", None)
        if namespace:
            return str(namespace)
    except Exception:
        pass
    return ""


def _ctx_task_queue(ctx: Any) -> str:
    value = getattr(ctx, "task_queue", None)
    if value:
        return str(value)
    try:
        from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

        info = temporal_nexus.info()
        task_queue = getattr(info, "task_queue", None)
        if task_queue:
            return str(task_queue)
    except Exception:
        pass
    return ""


def _nexus_auth_error_types() -> tuple[type[BaseException], ...]:
    try:
        from tenuo.exceptions import (
            TenuoError,
        )
        from tenuo.temporal.exceptions import WarrantExpired

        return (
            TenuoError,
            TemporalConstraintViolation,
            PopVerificationError,
            ChainValidationError,
            WarrantExpired,
        )
    except Exception:
        return (
            TemporalConstraintViolation,
            PopVerificationError,
            ChainValidationError,
        )


def _workflow_envelope_from_raw_headers(
    raw_headers: Mapping[str, bytes],
    *,
    ctx: Any,
    workflow_id: Optional[str],
    workflow_type: Optional[str],
    endpoint: Optional[str],
    service: Optional[str],
    operation: Optional[Any],
    mode: str,
) -> TenuoNexusWorkflowEnvelope:
    source_operation = operation or getattr(ctx, "operation", None)
    return TenuoNexusWorkflowEnvelope(
        version=_TENUO_NEXUS_WORKFLOW_ENVELOPE_VERSION,
        headers=_encode_nexus_headers(raw_headers),
        source_endpoint=endpoint,
        source_service=service or getattr(ctx, "service", None),
        source_operation=_operation_name(source_operation) if source_operation else None,
        target_workflow_id=workflow_id,
        target_workflow_type=workflow_type,
        mode=mode,
    )


def _workflow_headers_for_warrant(
    warrant: Any,
    key_id: str,
    warrant_chain: Optional[List[Any]],
    *,
    compress: bool,
    operation: str,
) -> Dict[str, bytes]:
    warrant, chain = _resolve_warrant_chain(warrant, warrant_chain, operation=operation)
    return tenuo_headers(warrant, key_id, compress=compress, warrant_chain=chain)


def _coerce_workflow_envelope(envelope: Any) -> TenuoNexusWorkflowEnvelope:
    if isinstance(envelope, TenuoNexusWorkflowEnvelope):
        return envelope
    if isinstance(envelope, Mapping):
        return TenuoNexusWorkflowEnvelope(
            version=str(envelope.get("version", "")),
            headers=dict(envelope.get("headers", {})),
            source_endpoint=envelope.get("source_endpoint"),
            source_service=envelope.get("source_service"),
            source_operation=envelope.get("source_operation"),
            target_workflow_id=envelope.get("target_workflow_id"),
            target_workflow_type=envelope.get("target_workflow_type"),
            mode=str(envelope.get("mode", "")),
        )
    if _dataclasses.is_dataclass(envelope) and not isinstance(envelope, type):
        return _coerce_workflow_envelope(_dataclasses.asdict(envelope))
    raise TenuoContextError(
        "Expected TenuoNexusWorkflowEnvelope or envelope-shaped mapping."
    )


def _verify_nexus_operation(
    ctx: Any,
    input: Any,
    config: Any,
    *,
    endpoint: Optional[str],
    service: Optional[str],
    operation: Optional[Any],
) -> Any:
    raw_headers = _decode_nexus_headers(getattr(ctx, "headers", {}) or {})
    args = nexus_input_args(input)
    start_ns = time.perf_counter_ns()
    try:
        tool_name = _ctx_tool_name(ctx, endpoint, service, operation)
    except _NexusEndpointMismatch as exc:
        warrant = _safe_extract_warrant_from_headers(raw_headers)
        tool_name = _ctx_tool_name_unchecked(ctx, endpoint, service, operation)
        endpoint_denial = TemporalConstraintViolation(
            tool=tool_name,
            arguments=args,
            constraint=str(exc),
            warrant_id=getattr(warrant, "id", None) or "none",
        )
        _emit_nexus_control_plane_event(
            config,
            ctx,
            warrant,
            None,
            tool_name,
            args,
            start_ns=start_ns,
            exc=endpoint_denial,
        )
        raise
    warrant = _extract_warrant_from_headers(raw_headers)
    if warrant is None:
        missing_warrant = TemporalConstraintViolation(
            tool=tool_name,
            arguments=args,
            constraint="No warrant provided for Nexus operation",
            warrant_id="none",
        )
        _emit_nexus_control_plane_event(
            config,
            ctx,
            None,
            None,
            tool_name,
            args,
            start_ns=start_ns,
            exc=missing_warrant,
        )
        raise missing_warrant
    _validate_nexus_tool_header(raw_headers, tool_name)
    _validate_nexus_arg_keys_header(raw_headers, args, tool_name)

    chain: Optional[List[Any]] = None
    chain_header = raw_headers.get(TENUO_CHAIN_HEADER)
    if chain_header:
        try:
            from tenuo_core import decode_warrant_stack_base64

            chain = list(decode_warrant_stack_base64(chain_header.decode("utf-8")))
            _validate_chain_ends_with_warrant(
                chain,
                warrant,
                operation="Nexus operation",
            )
        except Exception as exc:
            chain_exc = ChainValidationError(
                reason=f"Invalid Nexus warrant chain header: {exc}",
                depth=0,
            )
            _emit_nexus_control_plane_event(
                config,
                ctx,
                warrant,
                chain,
                tool_name,
                args,
                start_ns=start_ns,
                exc=chain_exc,
            )
            raise chain_exc from exc

    pop_header = raw_headers.get(TENUO_POP_HEADER)
    if not pop_header:
        missing_pop = PopVerificationError(
            reason="Missing PoP header for Nexus operation",
            activity_name=tool_name,
        )
        _emit_nexus_control_plane_event(
            config,
            ctx,
            warrant,
            chain,
            tool_name,
            args,
            start_ns=start_ns,
            exc=missing_pop,
        )
        raise missing_pop
    try:
        pop_bytes = base64.b64decode(pop_header, validate=True)
    except Exception as exc:
        pop_exc = PopVerificationError(
            reason=f"Malformed Nexus PoP header: {exc}",
            activity_name=tool_name,
        )
        _emit_nexus_control_plane_event(
            config,
            ctx,
            warrant,
            chain,
            tool_name,
            args,
            start_ns=start_ns,
            exc=pop_exc,
        )
        raise pop_exc from exc

    authorizer = None
    try:
        from tenuo_core import Authorizer

        revocation_list = config._last_good_revocation_list or config.revocation_list
        authorizer = _build_authorizer(
            Authorizer,
            config.trusted_roots,
            config,
            revocation_list=revocation_list,
        )
        approvals = _decode_approvals_header(raw_headers)
        from tenuo._enforcement import parents_from_presented_chain, verify_inbound_call
        from tenuo.runtime import bind_runtime, get_runtime

        runtime = getattr(config, "runtime", None) or get_runtime()
        with bind_runtime(runtime):
            enforcement = verify_inbound_call(
                tool_name=tool_name,
                tool_args=args,
                warrant=warrant,
                pop_signature=pop_bytes,
                authorizer=authorizer,
                warrant_chain=parents_from_presented_chain(chain, warrant),
                approvals=approvals,
            )
        if not enforcement.allowed:
            enforcement.raise_if_denied()
        chain_result = enforcement.chain_result
        _check_nexus_pop_replay(config, ctx, pop_bytes, tool_name)
        _emit_nexus_control_plane_event(
            config,
            ctx,
            warrant,
            chain,
            tool_name,
            args,
            start_ns=start_ns,
            chain_result=chain_result,
            authorizer=authorizer,
            verified_pop=pop_bytes,
            enforcement=enforcement,
        )
    except _nexus_auth_error_types() as exc:
        _emit_nexus_control_plane_event(
            config,
            ctx,
            warrant,
            chain,
            tool_name,
            args,
            start_ns=start_ns,
            exc=exc,
            authorizer=authorizer,
            verified_pop=pop_bytes,
        )
        raise
    except Exception as exc:
        raise TenuoContextError(
            f"Nexus operation authorization failed for {tool_name!r}: {exc}"
        ) from exc
    return warrant


def _presented_nexus_chain(
    warrant: Optional[Any],
    chain: Optional[List[Any]],
) -> Optional[List[Any]]:
    """Warrants presented with the call, for native receipt-v1 emission.

    Allows carry a ``chain_result``; denials do not. Receipts still need the
    presented chain (and the authorizer that decided) so a Nexus refusal can
    be signed as a receipt rather than only as a signed-event-derived record.
    """
    if chain:
        return list(chain)
    if warrant is not None:
        return [warrant]
    return None


def _emit_nexus_control_plane_event(
    config: Any,
    ctx: Any,
    warrant: Optional[Any],
    chain: Optional[List[Any]],
    tool_name: str,
    args: Dict[str, Any],
    *,
    start_ns: int,
    chain_result: Optional[Any] = None,
    exc: Optional[BaseException] = None,
    authorizer: Optional[Any] = None,
    verified_pop: Optional[bytes] = None,
    enforcement: Optional[Any] = None,
) -> None:
    latency_s = (time.perf_counter_ns() - start_ns) / 1e9
    redacted_args = _redact_nexus_args(config, args)
    request_id = getattr(ctx, "request_id", None)
    _record_nexus_metrics(config, tool_name, latency_s, exc, enforcement)
    _emit_nexus_audit_event(
        config, ctx, warrant, tool_name, redacted_args, exc, enforcement
    )

    control_plane = getattr(config, "control_plane", None)
    try:
        from tenuo._enforcement import EnforcementResult
        from tenuo.receipts import collect_enforcement_receipt

        latency_us = int(latency_s * 1e6)
        presented_chain = _presented_nexus_chain(warrant, chain)
        if exc is None:
            result = (
                _dataclasses.replace(
                    enforcement,
                    arguments=redacted_args,
                    chain_result=(
                        enforcement.chain_result
                        if enforcement.chain_result is not None
                        else chain_result
                    ),
                    authorizer=(
                        enforcement.authorizer
                        if enforcement.authorizer is not None
                        else authorizer
                    ),
                    presented_chain=(
                        enforcement.presented_chain
                        if enforcement.presented_chain is not None
                        else presented_chain
                    ),
                    verified_pop=(
                        enforcement.verified_pop
                        if enforcement.verified_pop is not None
                        else verified_pop
                    ),
                    pop_auth_args=(
                        enforcement.pop_auth_args
                        if enforcement.pop_auth_args is not None
                        else args
                    ),
                )
                if enforcement is not None
                else EnforcementResult(
                    allowed=True,
                    tool=tool_name,
                    arguments=redacted_args,
                    warrant_id=getattr(warrant, "id", None),
                    chain_result=chain_result,
                    authorizer=authorizer,
                    presented_chain=presented_chain,
                    verified_pop=verified_pop,
                    pop_auth_args=args,
                )
            )
            collect_enforcement_receipt(
                result,
                result.chain_result,
                runtime=getattr(config, "runtime", None),
            )
            if control_plane:
                control_plane.emit_for_enforcement(
                    result,
                    chain_result=result.chain_result,
                    latency_us=latency_us,
                    request_id=str(request_id) if request_id else None,
                )
            return

        result = _nexus_denial_result(
            exc,
            tool_name,
            args,
            redacted_args,
            warrant,
            authorizer=authorizer,
            presented_chain=presented_chain,
            verified_pop=verified_pop,
        )
        collect_enforcement_receipt(
            result, runtime=getattr(config, "runtime", None)
        )
        if control_plane:
            warrant_stack_b64 = _encode_nexus_warrant_stack_for_denial(warrant, chain)
            control_plane.emit_for_enforcement(
                result,
                chain_result=None,
                latency_us=latency_us,
                request_id=str(request_id) if request_id else None,
                warrant_stack_override=warrant_stack_b64,
            )
    except Exception:
        outcome = "allow" if exc is None else "denial"
        logger.warning(
            "Control plane emission failed for Nexus %s '%s'; audit event lost",
            outcome,
            tool_name,
            exc_info=True,
        )


def _record_nexus_metrics(
    config: Any,
    tool_name: str,
    latency_s: float,
    exc: Optional[BaseException],
    enforcement: Optional[Any] = None,
) -> None:
    metrics = getattr(config, "metrics", None)
    if metrics is None:
        return
    try:
        observed_enforcement = (
            enforcement
            if enforcement is not None and enforcement.observed
            else None
        )
        observed = observed_enforcement is not None
        if exc is None and not observed:
            metrics.record_authorized(
                tool=tool_name,
                workflow_type="nexus",
                latency_seconds=latency_s,
            )
        else:
            metrics.record_denied(
                tool=tool_name,
                reason=(
                    observed_enforcement.denial_reason
                    if observed_enforcement is not None
                    else str(exc)
                ),
                workflow_type="nexus",
                latency_seconds=latency_s,
            )
    except Exception:
        logger.warning(
            "Nexus metrics emission failed for '%s'",
            tool_name,
            exc_info=True,
        )


def _emit_nexus_audit_event(
    config: Any,
    ctx: Any,
    warrant: Optional[Any],
    tool_name: str,
    redacted_args: Dict[str, Any],
    exc: Optional[BaseException],
    enforcement: Optional[Any] = None,
) -> None:
    callback = getattr(config, "audit_callback", None)
    if not callback:
        return
    observed_enforcement = (
        enforcement
        if enforcement is not None and enforcement.observed
        else None
    )
    observed = observed_enforcement is not None
    allowed = exc is None and not observed
    if allowed and not getattr(config, "audit_allow", True):
        return
    if not allowed and not getattr(config, "audit_deny", True):
        return

    from tenuo.temporal._observability import TemporalAuditEvent

    request_id = str(getattr(ctx, "request_id", "") or "")
    task_queue = ""
    try:
        from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

        task_queue = str(getattr(temporal_nexus.info(), "task_queue", "") or "")
    except Exception:
        pass

    expires_at = None
    capabilities: List[str] = []
    if warrant is not None:
        expires_fn = getattr(warrant, "expires_at", None)
        if callable(expires_fn):
            try:
                expires_at = expires_fn()
            except Exception:
                expires_at = None
        capabilities = list(getattr(warrant, "tools", None) or [])

    try:
        from tenuo import __version__ as tenuo_version
    except ImportError:
        tenuo_version = "unknown"

    event = TemporalAuditEvent(
        workflow_id=request_id,
        workflow_type="nexus",
        workflow_run_id=request_id,
        activity_name=tool_name,
        activity_id=request_id,
        task_queue=task_queue,
        decision="ALLOW" if allowed else "DENY",
        tool=tool_name,
        arguments=redacted_args,
        warrant_id=getattr(warrant, "id", None) or "none",
        warrant_expires_at=expires_at,
        warrant_capabilities=capabilities,
        denial_reason=(
            None
            if allowed
            else observed_enforcement.denial_reason
            if observed_enforcement is not None
            else str(exc)
        ),
        constraint_violated=(
            observed_enforcement.constraint_violated
            if observed_enforcement is not None
            else getattr(exc, "constraint", None)
            if exc is not None
            else None
        ),
        tenuo_version=tenuo_version,
    )
    try:
        callback(event)
    except Exception as callback_exc:
        logger.error(
            "Audit callback failed for Nexus %s event (tool=%s): %s",
            "ALLOW" if allowed else "DENY",
            tool_name,
            callback_exc,
            exc_info=True,
        )


def _safe_extract_warrant_from_headers(raw_headers: Dict[str, bytes]) -> Optional[Any]:
    try:
        return _extract_warrant_from_headers(raw_headers)
    except Exception:
        return None


def _ctx_tool_name_unchecked(
    ctx: Any,
    endpoint: Optional[str],
    service: Optional[str],
    operation: Optional[Any],
) -> str:
    service_name = service or getattr(ctx, "service", None)
    operation_name = operation or getattr(ctx, "operation", None)
    return nexus_tool_name(
        endpoint or "unknown-endpoint",
        operation_name or "unknown-operation",
        service=service_name,
    )


def _validate_nexus_tool_header(
    raw_headers: Mapping[str, bytes],
    tool_name: str,
) -> None:
    raw_tool = raw_headers.get(TENUO_NEXUS_TOOL_HEADER)
    if raw_tool is None:
        raise TenuoContextError(
            "Nexus request is missing x-tenuo-tool-name; upgrade the caller to "
            "send the exact Tenuo tool name it used for PoP signing."
        )
    try:
        advertised_tool = raw_tool.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TenuoContextError(
            "Nexus request has malformed x-tenuo-tool-name; expected UTF-8."
        ) from exc
    if advertised_tool != tool_name:
        logger.warning(
            "Nexus Tenuo tool binding mismatch: caller advertised %r but "
            "handler derived %r",
            advertised_tool,
            tool_name,
        )
        raise TenuoContextError(
            "Nexus Tenuo tool binding mismatch; caller and handler disagree on "
            "endpoint/service/operation."
        )


def _validate_nexus_arg_keys_header(
    raw_headers: Mapping[str, bytes],
    args: Mapping[str, Any],
    tool_name: str,
) -> None:
    raw_keys = raw_headers.get(TENUO_ARG_KEYS_HEADER)
    if raw_keys is None:
        raise TenuoContextError(
            "Nexus request is missing x-tenuo-arg-keys; upgrade the caller to "
            "send the input fields it used for PoP signing."
        )
    try:
        decoded = raw_keys.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TenuoContextError(
            "Nexus request has malformed x-tenuo-arg-keys; expected UTF-8."
        ) from exc
    signed_keys = [] if decoded == "" else decoded.split(",")
    handler_keys = list(args.keys())
    if set(signed_keys) != set(handler_keys):
        logger.warning(
            "Nexus Tenuo argument binding mismatch for %s: caller advertised "
            "keys %r but handler derived keys %r",
            tool_name,
            signed_keys,
            handler_keys,
        )
        raise TenuoContextError(
            "Nexus Tenuo argument binding mismatch; caller and handler disagree "
            "on input fields."
        )


def _redact_nexus_args(config: Any, args: Dict[str, Any]) -> Dict[str, Any]:
    if not getattr(config, "redact_args_in_logs", True):
        return args
    return {key: "[REDACTED]" for key in args.keys()}


def _nexus_denial_result(
    exc: BaseException,
    tool_name: str,
    args: Dict[str, Any],
    redacted_args: Dict[str, Any],
    warrant: Optional[Any],
    *,
    authorizer: Optional[Any] = None,
    presented_chain: Optional[List[Any]] = None,
    verified_pop: Optional[bytes] = None,
) -> Any:
    from tenuo._enforcement import (
        EnforcementResult,
        _enforcement_result_from_chain_error_with_logging,
    )

    warrant_id = getattr(warrant, "id", None)
    if isinstance(exc, TemporalConstraintViolation):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=redacted_args,
            denial_reason=str(exc),
            constraint_violated=exc.constraint,
            error_type="constraint_violation",
            warrant_id=warrant_id,
            authorizer=authorizer,
            presented_chain=presented_chain,
            verified_pop=verified_pop,
            pop_auth_args=args,
        )
    if isinstance(exc, PopVerificationError):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=redacted_args,
            denial_reason=str(exc),
            error_type="invalid_pop",
            warrant_id=warrant_id,
            authorizer=authorizer,
            presented_chain=presented_chain,
            verified_pop=verified_pop,
            pop_auth_args=args,
        )
    if isinstance(exc, ChainValidationError):
        return EnforcementResult(
            allowed=False,
            tool=tool_name,
            arguments=redacted_args,
            denial_reason=str(exc),
            error_type="chain_invalid",
            warrant_id=warrant_id,
            authorizer=authorizer,
            presented_chain=presented_chain,
            verified_pop=verified_pop,
            pop_auth_args=args,
        )

    result = _enforcement_result_from_chain_error_with_logging(
        exc,
        tool_name,
        args,
        warrant_id,
        constraint_auth_args=args,
        warrant=warrant,
    )
    result.arguments = redacted_args
    result.authorizer = authorizer
    result.presented_chain = presented_chain
    result.verified_pop = verified_pop
    result.pop_auth_args = args
    return result


def _encode_nexus_warrant_stack_for_denial(
    warrant: Optional[Any],
    chain: Optional[List[Any]],
) -> Optional[str]:
    if warrant is None:
        return None
    try:
        from tenuo_core import encode_warrant_stack

        return encode_warrant_stack(chain or [warrant])
    except Exception:
        logger.debug(
            "encode_warrant_stack failed for Nexus denial audit; "
            "proceeding without warrant_stack_override",
            exc_info=True,
        )
        return None


def _ctx_tool_name(
    ctx: Any,
    endpoint: Optional[str],
    service: Optional[str],
    operation: Optional[Any],
) -> str:
    if not endpoint:
        raise TenuoContextError(
            "verify_nexus_operation requires endpoint= so warrants are bound "
            "to an explicit Nexus endpoint name."
        )
    _validate_ctx_endpoint(ctx, endpoint)
    service_name = service or getattr(ctx, "service", None)
    operation_name = operation or getattr(ctx, "operation", None)
    if (not service_name or not operation_name) and ctx is None:
        try:
            from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

            info = temporal_nexus.info()
            if not service_name:
                service_name = getattr(info, "service", None)
            if not operation_name:
                operation_name = getattr(info, "operation", None)
        except Exception:
            pass
    if not operation_name:
        raise TenuoContextError(
            "verify_nexus_operation requires operation= when the Nexus handler "
            "context does not expose an operation name."
        )
    return nexus_tool_name(
        endpoint,
        operation_name,
        service=service_name,
    )


def _validate_ctx_endpoint(ctx: Any, expected_endpoint: str) -> None:
    observed_endpoint = _ctx_endpoint(ctx)
    if observed_endpoint and observed_endpoint != expected_endpoint:
        raise _NexusEndpointMismatch(
            "Nexus endpoint mismatch: configured endpoint="
            f"{expected_endpoint!r}, but the handler context reports "
            f"{observed_endpoint!r}."
        )


def _ctx_endpoint(ctx: Any) -> Optional[str]:
    for attr in ("endpoint", "endpoint_name"):
        value = getattr(ctx, attr, None)
        if value:
            return str(value)
    try:
        from temporalio import nexus as temporal_nexus  # type: ignore[import-not-found]

        info = temporal_nexus.info()
    except Exception:
        return None
    value = getattr(info, "endpoint", None)
    if value:
        return str(value)
    return None


def _operation_name(operation: Any) -> str:
    try:
        import nexusrpc  # type: ignore[import-not-found]

        nexus_operation = nexusrpc.get_operation(operation)
        nexus_name = getattr(nexus_operation, "name", None)
        if isinstance(nexus_name, str) and nexus_name:
            return nexus_name
    except Exception:
        pass

    name = getattr(operation, "name", None)
    if isinstance(name, str) and name:
        return name
    if isinstance(operation, str):
        return operation
    return getattr(operation, "__name__", str(operation))


def _encode_nexus_headers(headers: Mapping[str, bytes]) -> Dict[str, str]:
    # Nexus Tenuo headers are emitted and consumed with lower-case names. The
    # caller-side reserved-header check is case-insensitive, but this transport
    # decoder remains case-sensitive so an intermediary that rewrites header
    # casing fails closed instead of selecting between colliding variants.
    encoded = {
        k: base64.b64encode(bytes(v)).decode("ascii")
        for k, v in headers.items()
        if k.startswith("x-tenuo-")
    }
    encoded[TENUO_NEXUS_HEADER_ENCODING] = _TENUO_NEXUS_HEADER_ENCODING_V1
    return encoded


def _decode_nexus_headers(headers: Mapping[str, Any]) -> Dict[str, bytes]:
    if headers.get(TENUO_NEXUS_HEADER_ENCODING) != _TENUO_NEXUS_HEADER_ENCODING_V1:
        return {
            k: v if isinstance(v, bytes) else str(v).encode("utf-8")
            for k, v in headers.items()
            if k != TENUO_NEXUS_HEADER_ENCODING and k.startswith("x-tenuo-")
        }
    decoded: Dict[str, bytes] = {}
    for k, v in headers.items():
        if k == TENUO_NEXUS_HEADER_ENCODING or not k.startswith("x-tenuo-"):
            continue
        try:
            raw = v if isinstance(v, bytes) else str(v).encode("ascii")
            decoded[k] = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise ChainValidationError(
                reason=f"Failed to decode Nexus Tenuo header {k!r}: {exc}",
                depth=0,
            ) from exc
    return decoded


def _as_nexus_unauthorized(exc: Exception) -> Exception:
    try:
        import nexusrpc  # type: ignore[import-not-found]

        return nexusrpc.HandlerError(
            str(exc),
            type=nexusrpc.HandlerErrorType.UNAUTHORIZED,
        )
    except Exception:
        return exc
