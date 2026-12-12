"""Temporal worker interceptors for Tenuo authorization enforcement.

Contains the outbound workflow interceptor (PoP injection), inbound workflow
interceptor (header extraction), TenuoWorkerInterceptor (worker-level
interceptor), and TenuoActivityInboundInterceptor (activity authorization
checks).
"""

from __future__ import annotations

import base64
import binascii
import inspect as _inspect
import json
import logging
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Dict, Iterator, List, Optional, Sequence

from tenuo.exceptions import (
    ApprovalGateTriggered,
    ApprovalExpired,
    ConstraintViolation,
    InsufficientApprovals,
    InvalidApproval,
    MissingSignature,
    RevokedError,
    SignatureInvalid,
    ToolNotAuthorized,
)
from tenuo.temporal._constants import (
    TENUO_APPROVALS_HEADER,
    TENUO_ARG_KEYS_HEADER,
    TENUO_CHAIN_HEADER,
    TENUO_KEY_ID_HEADER,
    TENUO_POP_HEADER,
    TENUO_TEMPORAL_PLUGIN_ID,
)
from tenuo.temporal._decorators import (
    _warrant_tool_name_for_activity_type,
    is_unprotected,
)
from tenuo.temporal._headers import (
    _extract_warrant_from_headers,
    _validate_chain_ends_with_warrant,
)
from tenuo.temporal._idempotency import _activity_idempotency_context
from tenuo.temporal._observability import (
    TemporalAuditEvent,
    _install_dropped_signal_audit_dispatcher,
)
from tenuo.temporal._pop import (
    _add_workflow_scope,
    _args_dict_uses_only_positional_fallback_keys,
    _args_to_dict_by_fn,
    _normalize_args_for_pop,
    _positional_pop_mismatch_message,
    _prevalidate_args_against_warrant,
    _validate_no_reserved_workflow_parameters,
    _warrant_tool_has_non_empty_field_constraints,
)
from tenuo.temporal._state import (
    _activity_fn_override,
    _activity_warrant_override,
    _current_run_key,
    _pending_activity_approvals,
    _pending_activity_fn,
    _pending_child_headers,
    _store_lock,
    _workflow_config_store,
    _workflow_headers_store,
)
from tenuo.temporal._dedup import PopDedupStore, _default_pop_dedup_store
from tenuo.temporal.exceptions import (
    ChainValidationError,
    LocalActivityError,
    PopVerificationError,
    RevocationStateStale,
    TemporalConstraintViolation,
    TenuoArgNormalizationError,
    TenuoContextError,
    TenuoTemporalError,
    WarrantExpired,
    _build_non_retryable_application_error,
    _build_retryable_application_error,
    _error_type_for_wire,  # noqa: F401 — re-exported for back-compat (tests import from here)
)

if TYPE_CHECKING:
    from tenuo.temporal._config import TenuoPluginConfig

logger = logging.getLogger("tenuo.temporal")

_CONFIG_REVOCATION_LIST = object()


def _build_authorizer(
    authorizer_cls: Any,
    trusted_roots: Any,
    config: "TenuoPluginConfig",
    *,
    revocation_list: Any = _CONFIG_REVOCATION_LIST,
    **kwargs: Any,
) -> Any:
    """Build an Authorizer with the worker's shared validation policy.

    ``revocation_list`` can override the config snapshot after a provider
    refresh. Missing core SRL support is an error, never a silent downgrade.
    """
    auth = authorizer_cls(trusted_roots=trusted_roots, **kwargs)
    if config.clearance_requirements:
        for tool, clearance in config.clearance_requirements.items():
            auth.require_clearance(tool, clearance)
    srl = (
        config.revocation_list
        if revocation_list is _CONFIG_REVOCATION_LIST
        else revocation_list
    )
    if srl is not None:
        auth.set_revocation_list(srl)
    return auth

# OTel is a soft dependency
try:
    from opentelemetry import trace as _otel_trace

    _otel_available = True
except ImportError:
    _otel_trace = None  # type: ignore[assignment]
    _otel_available = False

# Temporal interceptor base classes — fallback to object when not installed
_TemporalWorkerInterceptor: Any
_NexusOperationInboundInterceptor: Any
try:
    from temporalio.worker import Interceptor as _tw_interceptor

    _TemporalWorkerInterceptor = _tw_interceptor
except ImportError:  # pragma: no cover
    _TemporalWorkerInterceptor = object
try:
    from temporalio.worker import (
        NexusOperationInboundInterceptor as _nx_inbound,
    )

    _NexusOperationInboundInterceptor = _nx_inbound
except ImportError:  # pragma: no cover
    _NexusOperationInboundInterceptor = object


# ── Utility helpers ──────────────────────────────────────────────────────
# ``_error_type_for_wire`` lives in ``tenuo.temporal.exceptions`` so the
# workflow-context wrapper (``_workflow._fail_workflow_non_retryable``) can
# share it without importing this module. It is re-exported above under
# ``tenuo.temporal._interceptors._error_type_for_wire`` so the
# boundary-contract test's existing import path keeps working.


def _raise_non_retryable(violation: BaseException) -> None:
    """Raise *violation* wrapped in a non-retryable ``ApplicationError``.

    Authorization denials and PoP signing failures must never be retried —
    the warrant constraints and key resolver state do not change between
    attempts. Thin wrapper around
    :func:`_build_non_retryable_application_error` so every boundary
    wrapper shares exactly one construction site.
    """
    try:
        raise _build_non_retryable_application_error(violation) from violation
    except ImportError:  # temporalio not installed — re-raise raw
        raise violation


class _ApprovalHandlerRetry(Exception):
    """An approval handler raised a retryable Temporal application error."""

    def __init__(self, error: BaseException) -> None:
        super().__init__(str(error))
        self.error = error


def _replace_field(obj: Any, field: str, value: Any) -> Any:
    """Create a copy of a dataclass with one field replaced.

    Falls back to setattr for non-dataclass objects.
    """
    import dataclasses

    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return dataclasses.replace(obj, **{field: value})
    setattr(obj, field, value)
    return obj


_CHILD_POLICY_KEYS = frozenset({"tools", "constraints", "ttl_seconds", "child_key_id"})


def _workflow_type_name(workflow_ref: Any) -> str:
    """Resolve a child-workflow reference to its registered Temporal workflow
    type name.

    In practice ``StartChildWorkflowInput.workflow`` (what interceptors see)
    is already a plain string by the time it reaches any interceptor — the
    Temporal SDK itself resolves a ``@workflow.defn`` class / run-method
    reference to its registered name before building that input (see
    ``_WorkflowInstanceImpl.workflow_start_child_workflow``). The non-string
    branch below is a defensive fallback for direct/manual interceptor use
    (e.g. tests), not a path real ``workflow.start_child_workflow()`` calls
    exercise.
    """
    if isinstance(workflow_ref, str):
        return workflow_ref
    try:
        from temporalio import workflow as _workflow

        defn = _workflow._Definition.from_class(workflow_ref)  # type: ignore[attr-defined]
        if defn is not None and defn.name:
            return str(defn.name)
    except Exception:
        pass
    return getattr(workflow_ref, "__name__", str(workflow_ref))


# ── Outbound Workflow Interceptor ────────────────────────────────────────

class _TenuoWorkflowOutboundInterceptor:
    """Outbound workflow interceptor — transparently computes and injects PoP.

    This interceptor makes Tenuo authorization completely transparent.
    When ``workflow.execute_activity()`` is called (standard Temporal API),
    this interceptor automatically:
    1. Retrieves the warrant and key_id from workflow headers, resolves signing key via KeyResolver
    2. Computes the Proof-of-Possession signature using deterministic time
    3. Injects warrant + PoP into activity headers

    No special wrapper functions needed — works with standard Temporal code.
    """

    def __init__(self, next_outbound: Any, config: Optional["TenuoPluginConfig"] = None) -> None:
        self._next = next_outbound
        self.__dict__["_config"] = config

    def __getattr__(self, name: str) -> Any:
        return getattr(self._next, name)

    def start_activity(self, input: Any) -> Any:
        """Transparently compute and inject PoP for every activity."""
        from temporalio import workflow  # type: ignore[import-not-found]

        try:
            from temporalio.api.common.v1 import Payload  # type: ignore
        except ImportError:
            return self._next.start_activity(input)

        try:
            run_key = _current_run_key()
            activity_type = input.activity

            with _store_lock:
                pending_approvals = _pending_activity_approvals.pop(run_key, None)

            override_headers = _activity_warrant_override.get()
            if override_headers is not None:
                raw_headers = dict(override_headers)
            else:
                with _store_lock:
                    raw_headers = dict(_workflow_headers_store.get(run_key, {}))

            if raw_headers:
                warrant = _extract_warrant_from_headers(raw_headers)
                key_id_bytes = raw_headers.get(TENUO_KEY_ID_HEADER)

                if warrant and key_id_bytes:
                    key_id = key_id_bytes.decode("utf-8")

                    if not self._config or not self._config.key_resolver:
                        _raise_non_retryable(TenuoContextError(
                            "key_resolver is required for outbound PoP signing. "
                            "Set key_resolver in TenuoPluginConfig, or use a read-only worker "
                            "(no activities that need signing)."
                        ))

                    signer = self._config.key_resolver.resolve_sync(key_id)

                    activity_fn = getattr(input, "fn", None)
                    if activity_fn is None:
                        activity_fn = _activity_fn_override.get()
                    if activity_fn is None:
                        with _store_lock:
                            activity_fn = _pending_activity_fn.get(run_key)
                    if activity_fn is None and self._config is not None:
                        activity_fn = self._config._activity_registry.get(activity_type)

                    raw_args = getattr(input, "args", ()) or ()
                    _validate_no_reserved_workflow_parameters(activity_fn)
                    registered = self._config._activity_registry.get(activity_type) if self._config else None
                    use_registered_signature = registered is not None and (
                        registered is activity_fn or getattr(registered, "__func__", None) is activity_fn
                    )
                    args_dict = _args_to_dict_by_fn(
                        raw_args,
                        registered if use_registered_signature else activity_fn,
                        for_signing=not use_registered_signature,
                    )

                    pop_tool_name = _warrant_tool_name_for_activity_type(
                        self._config, activity_type, activity_fn
                    )

                    if raw_args and _args_dict_uses_only_positional_fallback_keys(
                        args_dict
                    ) and _warrant_tool_has_non_empty_field_constraints(
                        warrant, pop_tool_name
                    ):
                        msg = _positional_pop_mismatch_message(
                            pop_tool_name,
                            strict_mode=bool(
                                self._config and self._config.strict_mode
                            ),
                        )
                        if self._config and self._config.strict_mode:
                            raise TenuoContextError(msg)
                        logger.warning(msg)

                    args_dict = _normalize_args_for_pop(args_dict)
                    # Only the Activity's own argument names go in this header;
                    # the worker obtains the reserved workflow scope from Temporal.
                    arg_keys_csv = ",".join(args_dict.keys())
                    workflow_info = workflow.info()
                    args_dict = _add_workflow_scope(
                        warrant,
                        pop_tool_name,
                        args_dict,
                        getattr(workflow_info, "namespace", None),
                        getattr(workflow_info, "workflow_id", None),
                    )
                    _prevalidate_args_against_warrant(warrant, pop_tool_name, args_dict)

                    timestamp = int(workflow.now().timestamp())
                    pop_signature = warrant.sign(signer, pop_tool_name, args_dict, timestamp)
                    pop_encoded = base64.b64encode(bytes(pop_signature))

                    activity_headers = dict(input.headers or {})
                    for k, v in raw_headers.items():
                        activity_headers[k] = Payload(data=v)
                    activity_headers[TENUO_POP_HEADER] = Payload(data=pop_encoded)

                    activity_headers[TENUO_ARG_KEYS_HEADER] = Payload(
                        data=arg_keys_csv.encode("utf-8")
                    )

                    if pending_approvals:
                        encoded = json.dumps([
                            base64.b64encode(a.to_bytes()).decode("ascii")
                            for a in pending_approvals
                        ])
                        activity_headers[TENUO_APPROVALS_HEADER] = Payload(
                            data=encoded.encode("utf-8")
                        )

                    input = _replace_field(input, "headers", activity_headers)

                    if hasattr(input, "__dataclass_fields__") and "summary" in input.__dataclass_fields__:
                        current_summary = getattr(input, "summary", "") or ""
                        tool_label = pop_tool_name if pop_tool_name != activity_type else activity_type
                        prefix = f"[{TENUO_TEMPORAL_PLUGIN_ID}]"
                        if current_summary:
                            new_summary = f"{prefix} {tool_label}: {current_summary}"
                        else:
                            new_summary = f"{prefix} {tool_label}"
                        input = _replace_field(input, "summary", new_summary)

        except (TenuoContextError, TenuoArgNormalizationError) as e:
            _raise_non_retryable(e)
        except Exception as e:
            activity = getattr(input, "activity", "<unknown>")
            _raise_non_retryable(TenuoContextError(
                f"PoP computation failed for activity '{activity}': {e}. "
                f"Activity aborted (fail-closed)."
            ))

        return self._next.start_activity(input)

    async def start_child_workflow(self, input: Any) -> Any:
        """Inject Tenuo headers into child workflow starts.

        Two independent paths attach a child warrant, checked in order:

        1. **Pre-queued** via ``tenuo_execute_child_workflow()`` —
           ``_pending_child_headers`` already holds headers for this
           ``child_id``; attach them verbatim (unchanged from before
           ``child_warrant_policy`` existed).
        2. **``child_warrant_policy``** — for a *plain*
           ``workflow.start_child_workflow()`` / ``execute_child_workflow()``
           call (no explicit Tenuo call queued anything), when the parent
           workflow itself carries a warrant and a policy is configured, ask
           the policy how to narrow it for this child. If the policy mints
           no narrower warrant, the child is not started. See
           :attr:`TenuoPluginConfig.child_warrant_policy`.

        Declared ``async`` (unlike ``start_activity``) because path 2 must
        ``await`` a local activity to mint the child warrant —
        ``WorkflowOutboundInterceptor.start_child_workflow`` is itself an
        async method on the Temporal SDK, so overriding it as a coroutine
        function is well within contract.
        """
        try:
            from temporalio.api.common.v1 import Payload  # type: ignore
        except ImportError:
            return await self._next.start_child_workflow(input)

        child_id = input.id
        with _store_lock:
            raw_headers = _pending_child_headers.pop(child_id, None)

        if raw_headers is None:
            raw_headers = await self._maybe_policy_child_headers(input)

        if raw_headers:
            child_headers = dict(input.headers or {})
            for k, v in raw_headers.items():
                child_headers[k] = Payload(data=v)
            input = _replace_field(input, "headers", child_headers)

        return await self._next.start_child_workflow(input)

    async def _maybe_policy_child_headers(self, input: Any) -> Optional[Dict[str, bytes]]:
        """Apply ``child_warrant_policy`` to a plain child-workflow start, if configured."""
        policy = getattr(self._config, "child_warrant_policy", None) if self._config else None
        if policy is None:
            return None

        run_key = _current_run_key()
        with _store_lock:
            parent_raw_headers = dict(_workflow_headers_store.get(run_key, {}))
        if not parent_raw_headers:
            # No warrant on the parent at all -> nothing to narrow from. The
            # child simply starts unwarranted, same as without this feature.
            return None

        from tenuo.temporal._workflow import _fail_workflow_non_retryable

        child_workflow_type = _workflow_type_name(getattr(input, "workflow", None))
        try:
            parent_warrant = _extract_warrant_from_headers(parent_raw_headers)
        except Exception:
            parent_warrant = None
        if parent_warrant is None:
            # The parent carries Tenuo headers but no usable warrant. Starting
            # the child unwarranted would let it escape the parent's authority.
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy could not read the parent's warrant, so "
                f"child workflow {child_workflow_type!r} (id={input.id!r}) was "
                "not started."
            ))

        try:
            decision = policy(
                parent_warrant,
                child_workflow_type,
                input.id,
                getattr(input, "args", ()),
            )
        except Exception as exc:
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy raised for child workflow "
                f"{child_workflow_type!r} (id={input.id!r}): {exc}"
            )) from exc

        if decision is None:
            # A configured policy that mints no narrower warrant means the
            # child does not start: never unwarranted, never the parent's
            # warrant verbatim.
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy returned None for child workflow "
                f"{child_workflow_type!r} (id={input.id!r}), so it was not "
                "started. Return tools=[...] to start it with a narrower warrant."
            ))
        if not isinstance(decision, dict):
            raise _fail_workflow_non_retryable(TenuoContextError(
                "child_warrant_policy must return None or a dict of "
                "tenuo_execute_child_workflow()-style kwargs (tools=, "
                "constraints=, ttl_seconds=, child_key_id=); got "
                f"{type(decision).__name__}."
            ))
        # Unlike tenuo_execute_child_workflow(), omitting tools= here must not
        # mean "all of the parent's tools": a policy returning {} (or a typo'd
        # key) would otherwise hand the child the parent's full authority.
        unknown = set(decision) - _CHILD_POLICY_KEYS
        if unknown:
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy returned unknown keys {sorted(unknown)} for "
                f"child workflow {child_workflow_type!r}; allowed: "
                f"{sorted(_CHILD_POLICY_KEYS)}."
            ))
        tools = decision.get("tools")
        if not isinstance(tools, (list, tuple)) or not tools or not all(isinstance(t, str) for t in tools):
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy must name the child's tools explicitly "
                f"(non-empty tools=[...] of tool names) for child workflow {child_workflow_type!r}."
            ))
        constraints = decision.get("constraints")
        if constraints is not None and not (
            isinstance(constraints, dict)
            and all(isinstance(k, str) and isinstance(v, dict) for k, v in constraints.items())
        ):
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy constraints= must map tool names to dicts of "
                f"argument constraints for child workflow {child_workflow_type!r}."
            ))
        ttl_seconds = decision.get("ttl_seconds")
        child_key_id = decision.get("child_key_id")
        if (ttl_seconds is not None and (isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int))) or (
            child_key_id is not None and not isinstance(child_key_id, str)
        ):
            raise _fail_workflow_non_retryable(TenuoContextError(
                f"child_warrant_policy ttl_seconds= must be an int and child_key_id= a string "
                f"for child workflow {child_workflow_type!r}."
            ))

        from tenuo.temporal._workflow import _attenuated_headers

        return await _attenuated_headers(
            tools=list(tools),
            constraints=constraints,
            ttl_seconds=ttl_seconds,
            child_key_id=child_key_id,
        )

    def continue_as_new(self, input: Any) -> None:
        """Re-inject Tenuo headers so the next run keeps its warrant."""
        try:
            from temporalio.api.common.v1 import Payload  # type: ignore
        except ImportError:
            return self._next.continue_as_new(input)

        run_key = _current_run_key()
        with _store_lock:
            raw_headers = _workflow_headers_store.get(run_key, {})

        if raw_headers:
            can_headers = dict(input.headers or {})
            for k, v in raw_headers.items():
                can_headers[k] = Payload(data=v)
            input = _replace_field(input, "headers", can_headers)

        return self._next.continue_as_new(input)

    # Nexus operation authorization is implemented in ``temporal._nexus``.
    # The workflow interceptor does not override ``start_nexus_operation`` so
    # mixed services can adopt Nexus protection explicitly per operation.

    def start_local_activity(self, input: Any) -> Any:
        """Block protected local activities unless @unprotected is set."""
        if self._config and self._config.block_local_activities:
            activity_fn = getattr(input, "fn", None)
            if activity_fn is not None and not is_unprotected(activity_fn):
                activity_name = getattr(input, "activity", repr(activity_fn))
                raise LocalActivityError(str(activity_name))
        return self._next.start_local_activity(input)


# ── Inbound Workflow Interceptor ─────────────────────────────────────────

def _record_dropped_signal(config: "TenuoPluginConfig", tool: str, warrant_id: str) -> None:
    """Audit and count a dropped signal once.

    This runs in workflow code, which re-runs on every replay, so it skips
    replays. A raising callback or metric is logged and never changes the drop.
    The metric label is fixed: the sender picks the signal name, so one label
    per name would let them grow metric cardinality without bound.
    """
    callback = config.audit_callback if config.audit_deny else None
    if config.metrics is None and callback is None:
        return
    from temporalio import workflow  # type: ignore[import-not-found]

    if workflow.unsafe.is_replaying():
        return
    info = workflow.info()
    reason = "signal not in authorized_signals"
    if config.metrics is not None:
        try:
            config.metrics.record_denied(
                tool="signal:<unlisted>", reason=reason, workflow_type=info.workflow_type, latency_seconds=0.0
            )
        except Exception:
            logger.error("Metrics failed for dropped %s", tool, exc_info=True)
    if callback is not None:
        from tenuo import __version__

        event = TemporalAuditEvent(
            workflow_id=info.workflow_id,
            workflow_type=info.workflow_type,
            workflow_run_id=info.run_id,
            activity_name="",
            activity_id="",
            task_queue=info.task_queue,
            decision="DENY",
            tool=tool,
            arguments={},
            warrant_id=warrant_id,
            warrant_expires_at=None,
            warrant_capabilities=[],
            denial_reason=reason,
            constraint_violated="authorized_signals",
            timestamp=workflow.now(),
            tenuo_version=__version__,
        )
        dispatcher = getattr(config, "_dropped_signal_audit_dispatcher", None)
        if dispatcher is None:
            # Configuring the callback after worker construction is unsupported;
            # never fall back to invoking arbitrary user code in the sandbox.
            logger.error(
                "Dropped-signal audit dispatcher is not initialized; event lost "
                "for %s. Configure audit_callback before constructing the worker.",
                tool,
            )
        else:
            dispatcher.submit(callback, event)


class _TenuoWorkflowInboundInterceptor:
    """Workflow interceptor — extracts Tenuo headers and cleans up on completion.

    **Inbound** half: extracts ``x-tenuo-*`` headers from the Temporal
    ``Payload`` mapping delivered by the server and writes them into
    ``_workflow_headers_store``.

    **Outbound** half (via ``init()``): wraps the next outbound
    interceptor with ``_TenuoWorkflowOutboundInterceptor``.
    """

    _config: Optional["TenuoPluginConfig"] = None

    def __init__(self, next_interceptor: Any) -> None:
        self.next = next_interceptor
        self._workflow_started = False
        self._early_handlers = 0
        self._early_owned_config = False
        self._early_owned_headers = False

    def init(self, outbound: Any) -> None:
        self.next.init(_TenuoWorkflowOutboundInterceptor(outbound, self._config))

    async def execute_workflow(self, input: Any) -> Any:
        run_key = _current_run_key()
        # The body now owns registration and its existing finally owns cleanup,
        # even if an early async handler is still suspended.
        self._workflow_started = True

        incoming: Dict[str, bytes] = {}
        for key, payload in (getattr(input, "headers", None) or {}).items():
            if key.startswith("x-tenuo-"):
                data = getattr(payload, "data", None)
                if data is not None:
                    incoming[key] = data

        if incoming:
            with _store_lock:
                _workflow_headers_store[run_key] = incoming

        if self._config is not None:
            with _store_lock:
                _workflow_config_store[run_key] = self._config

        try:
            return await self.next.execute_workflow(input)
        finally:
            with _store_lock:
                _workflow_headers_store.pop(run_key, None)
                _workflow_config_store.pop(run_key, None)

    @contextmanager
    def _registered_handler_run(self) -> Iterator[None]:
        """Scope early registration to handlers until the workflow body starts.

        A denied first activation may never enter execute_workflow's finally.
        Keep registration available to overlapping early handlers (including
        their outbound calls), but release entries we created when the last
        handler exits unless the body has taken ownership.
        """
        if self._workflow_started:
            yield
            return

        run_key = _current_run_key()
        if self._early_handlers == 0:
            with _store_lock:
                self._early_owned_config = run_key not in _workflow_config_store
                self._early_owned_headers = run_key not in _workflow_headers_store
        self._early_handlers += 1
        try:
            self._ensure_run_registered()
            yield
        finally:
            self._early_handlers -= 1
            if self._early_handlers == 0 and not self._workflow_started:
                with _store_lock:
                    if self._early_owned_config:
                        _workflow_config_store.pop(run_key, None)
                    if self._early_owned_headers:
                        _workflow_headers_store.pop(run_key, None)

    def _ensure_run_registered(self) -> None:
        """Register this run's config before a first-activation signal or update.

        Temporal can deliver a signal or update in the same activation as
        workflow start, and it runs that handler before ``execute_workflow``.
        ``authorized_signals`` / ``authorized_updates`` live on the run
        config. If the handler runs first, the check used to see no config
        and allow the call.
        """
        run_key = _current_run_key()
        with _store_lock:
            if run_key in _workflow_config_store:
                return
            if self._config is not None:
                _workflow_config_store[run_key] = self._config
        try:
            from tenuo.temporal._headers import _current_workflow_headers

            incoming = {
                key: value
                for key, value in _current_workflow_headers().items()
                if key.startswith("x-tenuo-")
            }
        except Exception:
            logger.debug(
                "Could not copy workflow start headers before the workflow body",
                exc_info=True,
            )
            return
        if not incoming:
            return
        with _store_lock:
            _workflow_headers_store.setdefault(run_key, incoming)

    def _resolve_config(self) -> Optional["TenuoPluginConfig"]:
        run_key = _current_run_key()
        with _store_lock:
            return _workflow_config_store.get(run_key)

    def _resolve_warrant_id(self) -> str:
        """Return the warrant id from stored workflow headers, or a fallback.

        Signal / update denials surface the warrant id so audit consumers can
        correlate the denial back to the caller's warrant. If no warrant is
        present (signal-only constraints without a warrant) or decoding fails
        (malformed header) we return a distinct sentinel so audit logs never
        fabricate a real-looking id.
        """
        run_key = _current_run_key()
        with _store_lock:
            headers = _workflow_headers_store.get(run_key)
        if not headers:
            return "<no-warrant>"
        try:
            from tenuo.temporal._headers import _extract_warrant_from_headers
            warrant = _extract_warrant_from_headers(headers)
        except Exception:
            return "<undecodable-warrant>"
        if warrant is None:
            return "<no-warrant>"
        return getattr(warrant, "id", "") or "<no-warrant>"

    async def handle_signal(self, input: Any) -> None:
        with self._registered_handler_run():
            return await self._handle_signal(input)

    async def _handle_signal(self, input: Any) -> None:
        config = self._resolve_config()
        if config and config.authorized_signals is not None:
            signal_name = getattr(input, "signal", None)
            if signal_name not in config.authorized_signals:
                # Drop, don't raise: a raised denial fails the run, so any
                # caller who can signal could end the workflow.
                from temporalio import workflow  # type: ignore[import-not-found]

                warrant_id = self._resolve_warrant_id()
                # Workflow code re-runs on every replay; log the drop once.
                if not workflow.unsafe.is_replaying():
                    logger.warning(
                        "Signal '%s' dropped (warrant_id=%s): not in authorized_signals",
                        signal_name,
                        warrant_id,
                    )
                _record_dropped_signal(config, f"signal:{signal_name}", warrant_id)
                return
        return await self.next.handle_signal(input)

    async def handle_query(self, input: Any) -> Any:
        return await self.next.handle_query(input)

    def handle_update_validator(self, input: Any) -> None:
        with self._registered_handler_run():
            return self._handle_update_validator(input)

    def _handle_update_validator(self, input: Any) -> None:
        config = self._resolve_config()
        if config and config.authorized_updates is not None:
            update_name = getattr(input, "update", None)
            if update_name not in config.authorized_updates:
                warrant_id = self._resolve_warrant_id()
                logger.warning(
                    "Update '%s' rejected at validation (warrant_id=%s): "
                    "not in authorized_updates",
                    update_name,
                    warrant_id,
                )
                raise TemporalConstraintViolation(
                    tool=f"update:{update_name}",
                    arguments={},
                    constraint=f"Update not authorized: {update_name}",
                    warrant_id=warrant_id,
                )
        return self.next.handle_update_validator(input)

    async def handle_update_handler(self, input: Any) -> Any:
        with self._registered_handler_run():
            return await self._handle_update_handler(input)

    async def _handle_update_handler(self, input: Any) -> Any:
        config = self._resolve_config()
        if config and config.authorized_updates is not None:
            update_name = getattr(input, "update", None)
            if update_name not in config.authorized_updates:
                raise TemporalConstraintViolation(
                    tool=f"update:{update_name}",
                    arguments={},
                    constraint=f"Update not authorized: {update_name}",
                    warrant_id=self._resolve_warrant_id(),
                )
        return await self.next.handle_update_handler(input)


# ── TenuoWorkerInterceptor (worker interceptor) ─────────────────────────

class TenuoWorkerInterceptor(_TemporalWorkerInterceptor):
    """Temporal Python SDK worker interceptor: warrant authorization (middleware / security).

    This is the low-level worker interceptor. Most users should use
    :class:`tenuo.temporal_plugin.TenuoTemporalPlugin` (a ``SimplePlugin`` that
    wires this interceptor up for you). Use this class directly only when you
    are hand-composing your own ``SimplePlugin`` or already have a custom
    ``Plugin`` and just want Tenuo's authorization interceptor.

    Stable identifier: :data:`TENUO_TEMPORAL_PLUGIN_ID` (``tenuo.TenuoTemporalPlugin``)
    for worker logs and Temporal Web activity summaries.

    Parameters
    ----------
    config:
        The Tenuo plugin configuration.
    task_queue:
        The task queue this worker will be registered on. When provided,
        ``config`` is registered under *task_queue* so that the internal
        mint/delegation activity (:func:`workflow_grant`,
        :func:`tenuo_execute_child_workflow` with ``constraints=``, …) can
        resolve the correct key resolver for the worker that owns the
        activity. Pass the same string you pass to ``Worker(...,
        task_queue=...)``.

        Omitting ``task_queue`` is supported for back-compat with setups
        that never use delegation/mint features, but is discouraged. If
        you don't pass it here, you must call
        :func:`register_worker_config` before ``Worker(...)`` starts.
        Otherwise the first delegation call inside a workflow will raise
        :class:`TenuoContextError` with a remediation message.

        :class:`TenuoTemporalPlugin` reads the task queue off the worker
        config automatically; this kwarg only matters for manual setups
        where the interceptor is constructed outside the plugin.
    """

    def __init__(
        self,
        config: "TenuoPluginConfig",
        *,
        task_queue: Optional[str] = None,
    ) -> None:
        super().__init__()

        if config.control_plane is None:
            from tenuo.control_plane import get_or_create
            # Mutate the caller's config in place so Nexus verify/decorators
            # that captured this object see the same control-plane client.
            # Do not use ``dataclasses.replace``: it re-runs ``__post_init__``
            # and fails configs built with ``trusted_roots_provider=``.
            config.control_plane = get_or_create()
        self._config = config
        self._version = self._get_version()
        if config.audit_callback is not None and config.audit_deny:
            _install_dropped_signal_audit_dispatcher(config)

        if task_queue:
            # Self-register so manual users (not using
            # TenuoTemporalPlugin) don't have to remember a second call.
            # One object, one construction site, queue routing closed.
            from tenuo.temporal._state import _set_worker_config

            _set_worker_config(config, task_queue=task_queue)
        try:
            import tenuo_core as _tc  # noqa: F401
        except ImportError as _e:
            raise RuntimeError(
                "tenuo_core is not installed. "
                "Install tenuo with the native extension: pip install 'tenuo[temporal]'.\n\n"
                "If tenuo_core is installed but you are seeing a PyO3 sandbox error, "
                "ensure passthrough_modules are declared on the worker:\n\n"
                "    SandboxRestrictions.default.with_passthrough_modules('tenuo', 'tenuo_core')\n\n"
                "See the module docstring for a full Worker setup example."
            ) from _e

        if getattr(config, "nexus_pop_replay_protection", False):
            nexus_store = config.pop_dedup_store or _default_pop_dedup_store
            if not callable(getattr(nexus_store, "check_pop_replay_for_owner", None)):
                from tenuo.exceptions import ConfigurationError

                raise ConfigurationError(
                    "TenuoPluginConfig(nexus_pop_replay_protection=True) requires "
                    "pop_dedup_store to implement "
                    "check_pop_replay_for_owner(dedup_key, owner_id, now, "
                    "ttl_seconds, *, activity_name). Disable "
                    "nexus_pop_replay_protection or provide an owner-aware shared "
                    "dedup store."
                )

        if config.pop_dedup_store is None:
            logger.warning(
                "TenuoPluginConfig: using in-memory PopDedupStore — this is "
                "single-process only and provides NO replay protection across "
                "multiple workers or replicas. In any horizontally-deployed "
                "environment, set pop_dedup_store= to a shared backend "
                "(Redis, Memcached, etc.) for fleet-wide PoP replay prevention. "
                "Set pop_dedup_store=InMemoryPopDedupStore() explicitly to "
                "acknowledge the single-process mode and silence this warning."
            )

        logger.debug(
            "Loaded %s (warrant authorization middleware for Temporal Python SDK)",
            TENUO_TEMPORAL_PLUGIN_ID,
        )

    def __repr__(self) -> str:
        return f"<{TENUO_TEMPORAL_PLUGIN_ID}>"

    def _get_version(self) -> str:
        """Get Tenuo version for audit events."""
        try:
            from tenuo import __version__

            return __version__
        except ImportError:
            return "unknown"

    def intercept_activity(
        self,
        next_interceptor: Any,
    ) -> Any:
        """Return activity inbound wrapper."""
        return TenuoActivityInboundInterceptor(
            next_interceptor,
            self._config,
            self._version,
        )

    def intercept_nexus_operation(self, next: Any) -> Any:
        """Authorize every inbound Nexus start before handler code runs."""
        return TenuoNexusOperationInboundInterceptor(next, self._config)

    def workflow_interceptor_class(
        self,
        input: Any,
    ) -> Optional[type]:
        """Return workflow interceptor class that captures Tenuo headers."""
        bound_config = self._config
        interceptor_cls = type(
            "_TenuoWorkflowInboundInterceptor",
            (_TenuoWorkflowInboundInterceptor,),
            {"_config": bound_config},
        )
        return interceptor_cls


# ── Nexus Inbound Interceptor ────────────────────────────────────────────


class TenuoNexusOperationInboundInterceptor(_NexusOperationInboundInterceptor):
    """Verify Tenuo headers on every inbound Nexus operation start."""

    def __init__(self, next_interceptor: Any, config: Any) -> None:
        if _NexusOperationInboundInterceptor is object:
            self.next = next_interceptor
        else:
            super().__init__(next_interceptor)
        self._config = config

    async def execute_nexus_operation_start(self, input: Any) -> Any:
        from tenuo.temporal.exceptions import TenuoContextError
        from tenuo.temporal._nexus import verify_nexus_operation

        endpoint = getattr(self._config, "nexus_endpoint", None)
        if not endpoint:
            raise TenuoContextError(
                "TenuoPluginConfig.nexus_endpoint is required when this worker "
                "handles Nexus operations. Set it to the endpoint name this "
                "worker serves so inbound Nexus calls are authorized by default."
            )
        from tenuo.temporal._pop import _is_nexus_lazy_value, _prepare_nexus_lazy_value

        if _is_nexus_lazy_value(input.input):
            await _prepare_nexus_lazy_value(input.input)
        warrant = verify_nexus_operation(
            input.ctx,
            input.input,
            self._config,
            endpoint=endpoint,
            raise_nexus_error=True,
        )
        from tenuo.temporal._nexus import (
            _ctx_tool_name,
            _nexus_verified_args,
            _nexus_verified_ctx,
            _nexus_verified_request_id,
            _nexus_verified_tool_name,
            _nexus_verified_warrant,
            nexus_input_args,
        )

        request_id = getattr(input.ctx, "request_id", None)
        ctx_token = _nexus_verified_ctx.set(input.ctx)
        request_token = _nexus_verified_request_id.set(
            str(request_id) if request_id is not None else None
        )
        warrant_token = _nexus_verified_warrant.set(warrant)
        tool_token = _nexus_verified_tool_name.set(
            _ctx_tool_name(input.ctx, endpoint, None, None)
        )
        args_token = _nexus_verified_args.set(nexus_input_args(input.input))
        try:
            return await self.next.execute_nexus_operation_start(input)
        finally:
            _nexus_verified_args.reset(args_token)
            _nexus_verified_tool_name.reset(tool_token)
            _nexus_verified_request_id.reset(request_token)
            _nexus_verified_warrant.reset(warrant_token)
            _nexus_verified_ctx.reset(ctx_token)


# ── Activity Inbound Interceptor ─────────────────────────────────────────


def _constraint_label_from_auth_exc(auth_exc: Exception) -> Optional[str]:
    """Extract a constraint label for denial metrics/audit from an auth exception."""
    from tenuo.exceptions import ConstraintViolation as CoreConstraintViolation

    if isinstance(auth_exc, TemporalConstraintViolation):
        return auth_exc.constraint
    if isinstance(auth_exc, CoreConstraintViolation):
        from tenuo._enforcement import _constraint_field_from_exception

        return _constraint_field_from_exception(auth_exc)
    return None


def _activity_denial_error_type(
    exc: Optional[BaseException] = None,
    constraint: Optional[str] = None,
    error_type: Optional[str] = None,
) -> Optional[str]:
    """Receipt key 10 category for an activity denial.

    Native receipt-v1 maps ``EnforcementResult.error_type`` to a decision
    code. Without this, activity denials all land as ``authorization-failed``.
    """
    if error_type:
        return error_type
    if exc is not None:
        if isinstance(exc, TemporalConstraintViolation):
            return "constraint_violation"
        if isinstance(exc, PopVerificationError):
            return "invalid_pop"
        if isinstance(exc, ChainValidationError):
            return "chain_invalid"
        if isinstance(exc, WarrantExpired):
            return "expired"
        if isinstance(exc, RevocationStateStale):
            return "revocation_state_stale"
        from tenuo._enforcement import _enforcement_result_from_chain_error

        return _enforcement_result_from_chain_error(exc, "", {}, None).error_type
    if constraint in {"max_chain_depth_exceeded", "chain_header_invalid"}:
        return "chain_invalid"
    if constraint:
        return "constraint_violation"
    return None


class TenuoActivityInboundInterceptor:
    """Activity-level interceptor that performs authorization checks."""

    def __init__(
        self,
        next_interceptor: Any,
        config: "TenuoPluginConfig",
        version: str,
    ) -> None:
        self._next = next_interceptor
        self._config = config
        self._version = version
        self._pop_dedup_store: PopDedupStore = (
            config.pop_dedup_store or _default_pop_dedup_store
        )
        self._trusted_roots_provider = config.trusted_roots_provider
        self._trusted_roots_refresh_interval = config.trusted_roots_refresh_interval_secs
        self._authorizer: Optional[Any] = None
        self._retry_authorizer: Optional[Any] = None
        try:
            snapshot = config._provider_snapshot()
            self._authorizer, self._retry_authorizer = self._build_authorizers(
                snapshot.trusted_roots,
                snapshot.revocation_list,
            )
            self._installed_provider_snapshot = snapshot
        except ImportError as e:
            from tenuo.exceptions import ConfigurationError
            raise ConfigurationError(
                "tenuo_core is required for TenuoWorkerInterceptor (Authorizer). "
                "Install tenuo with the native extension, or ensure the "
                "interpreter can import tenuo_core."
            ) from e

    def _build_authorizers(
        self,
        roots: Any,
        revocation_list: Any,
    ) -> tuple[Any, Optional[Any]]:
        """Build both authorizers from one coherent provider snapshot."""
        from tenuo_core import Authorizer

        authorizer = _build_authorizer(
            Authorizer,
            roots,
            self._config,
            revocation_list=revocation_list,
        )
        retry_authorizer = None
        if self._config.retry_pop_max_windows is not None:
            retry_authorizer = _build_authorizer(
                Authorizer,
                roots,
                self._config,
                revocation_list=revocation_list,
                pop_max_windows=self._config.retry_pop_max_windows,
            )
        return authorizer, retry_authorizer

    def _sync_authorizers_from_provider_snapshot(self) -> None:
        """Install provider state published by another Activity interceptor."""
        snapshot = self._config._provider_snapshot()
        if snapshot is self._installed_provider_snapshot:
            return
        authorizer, retry_authorizer = self._build_authorizers(
            snapshot.trusted_roots,
            snapshot.revocation_list,
        )
        self._authorizer = authorizer
        self._retry_authorizer = retry_authorizer
        self._installed_provider_snapshot = snapshot

    def _maybe_refresh_trusted_roots(self) -> None:
        """Rebuild Authorizer from ``trusted_roots_provider`` on a fixed interval."""
        import time as _time

        p = self._trusted_roots_provider
        interval = self._trusted_roots_refresh_interval
        if p is None or interval is None:
            return
        now = _time.monotonic()
        if (
            now - self._config._last_trusted_roots_refresh_attempt_monotonic
        ) < interval:
            self._sync_authorizers_from_provider_snapshot()
            return
        with self._config._provider_state_lock:
            now2 = _time.monotonic()
            if (
                now2 - self._config._last_trusted_roots_refresh_attempt_monotonic
            ) >= interval:
                try:
                    roots = list(p())
                    if not roots:
                        logger.warning(
                            "trusted_roots_provider returned empty during refresh; "
                            "keeping prior Authorizer"
                        )
                    else:
                        snapshot = self._config._provider_snapshots
                        authorizer, retry_authorizer = self._build_authorizers(
                            roots,
                            snapshot.revocation_list,
                        )
                        self._config._record_provider_snapshot(trusted_roots=roots)
                        self._authorizer = authorizer
                        self._retry_authorizer = retry_authorizer
                        self._installed_provider_snapshot = (
                            self._config._provider_snapshots
                        )
                except Exception as e:
                    logger.warning(
                        "trusted_roots_provider failed during refresh: %s", e
                    )
                finally:
                    self._config._last_trusted_roots_refresh_attempt_monotonic = (
                        _time.monotonic()
                    )
        self._sync_authorizers_from_provider_snapshot()

    def _maybe_refresh_revocation_list(self) -> None:
        """Refresh the SRL from ``revocation_list_provider`` on a fixed interval."""
        import time as _time

        provider = self._config.revocation_list_provider
        interval = self._config.revocation_refresh_secs
        if provider is None or interval is None:
            self._raise_if_revocation_state_stale(_time.monotonic())
            return
        now = _time.monotonic()
        if (
            now - self._config._last_revocation_refresh_attempt_monotonic
        ) >= interval:
            with self._config._provider_state_lock:
                now2 = _time.monotonic()
                if (
                    now2 - self._config._last_revocation_refresh_attempt_monotonic
                ) >= interval:
                    try:
                        try:
                            srl = provider()
                        except Exception as e:
                            logger.warning(
                                "revocation_list_provider failed during refresh: %s", e
                            )
                        else:
                            if srl is None:
                                logger.warning(
                                    "revocation_list_provider returned None during "
                                    "refresh; keeping prior revocation list"
                                )
                            else:
                                snapshot = self._config._provider_snapshots
                                authorizer, retry_authorizer = self._build_authorizers(
                                    snapshot.trusted_roots,
                                    srl,
                                )
                                self._config._record_provider_snapshot(
                                    revocation_list=srl
                                )
                                self._authorizer = authorizer
                                self._retry_authorizer = retry_authorizer
                                self._installed_provider_snapshot = (
                                    self._config._provider_snapshots
                                )
                    except Exception as e:
                        logger.warning("SRL refresh failed: %s", e)
                    finally:
                        # Advance on every attempt so a broken source retries on
                        # interval instead of on every subsequent activity.
                        self._config._last_revocation_refresh_attempt_monotonic = (
                            _time.monotonic()
                        )

        self._sync_authorizers_from_provider_snapshot()
        self._raise_if_revocation_state_stale(_time.monotonic())

    def _raise_if_revocation_state_stale(self, now: float) -> None:
        max_staleness = self._config.max_revocation_refresh_staleness_secs
        if max_staleness is None:
            return
        snapshot = self._config._provider_snapshot()
        refreshed_at = snapshot.revocation_refreshed_at
        stale_for = (
            float("inf")
            if refreshed_at is None
            else max(0.0, now - refreshed_at)
        )
        if stale_for >= max_staleness:
            raise RevocationStateStale(stale_for, max_staleness)

    def init(self, outbound: Any) -> None:
        """Called by Temporal to initialize the interceptor with an outbound impl."""
        self._next.init(outbound)

    @staticmethod
    def _wrap_as_non_retryable(exc: Exception) -> Exception:
        """Wrap authorization failures as non-retryable ``ApplicationError``.

        Thin wrapper around :func:`_build_non_retryable_application_error`
        so every boundary wrapper shares one construction site and one
        enforcement point for the three-leg wire contract
        (``non_retryable=True`` + stable ``error_code`` + ``__cause__``).
        """
        try:
            return _build_non_retryable_application_error(exc)
        except ImportError:
            return exc

    @staticmethod
    def _wrap_as_retryable(exc: Exception) -> Exception:
        """Wrap a transient authorization dependency failure for Temporal retry."""
        try:
            return _build_retryable_application_error(exc)
        except ImportError:
            return exc

    async def execute_activity(self, input: Any) -> Any:
        """Intercept activity execution for authorization."""
        try:
            from temporalio import activity  # type: ignore[import-not-found]
        except ImportError:
            return await self._next.execute_activity(input)

        info = activity.info()

        import time
        start_ns = time.perf_counter_ns()
        chain_result = None
        activity_fn = getattr(input, "fn", None)

        # -- Helper: shared denial branch (used by phases 4 and 6) --
        async def _deny_or_continue(tool: str, reason: str) -> Optional[Any]:
            if self._config.dry_run:
                logger.warning(
                    "DRY-RUN mode: would deny activity %s in workflow %s (%s); "
                    "executing anyway. Not for production.",
                    tool,
                    info.workflow_id,
                    reason,
                )
                return await self._next.execute_activity(input)

            if self._config.on_denial == "log":
                logger.warning(f"Authorization denied for {tool}: {reason}")
            return None

        # -- 1. Local Activity Protection --
        is_local = getattr(info, "is_local", False)

        if is_local and self._config.block_local_activities:
            if activity_fn is None:
                logger.warning(
                    f"Local activity {info.activity_type} denied: cannot determine protection status (fail-closed)"
                )
                raise self._wrap_as_non_retryable(LocalActivityError(info.activity_type))

            if not is_unprotected(activity_fn):
                raise self._wrap_as_non_retryable(LocalActivityError(info.activity_type))

            return await self._next.execute_activity(input)

        # -- 2. Header Extraction --
        headers: Dict[str, bytes] = {}
        input_headers = getattr(input, "headers", None) or {}
        for k, v in input_headers.items():
            if k.startswith("x-tenuo-"):
                if isinstance(v, bytes):
                    headers[k] = v
                elif hasattr(v, "data") and isinstance(getattr(v, "data", None), bytes):
                    headers[k] = v.data

        # -- 3. Warrant Extraction --
        try:
            warrant = _extract_warrant_from_headers(headers)
        except ChainValidationError as chain_exc:
            # Emit a DENY audit event before raising: operators routing
            # audit events to OTel/Datadog/Braintrust would otherwise be
            # blind to malformed-header ingress attempts (the Temporal
            # ApplicationError reaches the workflow caller, but doesn't
            # flow through the authorization audit pipeline).
            self._emit_malformed_warrant_denial_event(
                info=info,
                reason=str(chain_exc),
                start_ns=start_ns,
            )
            raise self._wrap_as_non_retryable(chain_exc) from chain_exc

        # -- 4. Unauthenticated Execution Handling --
        if warrant is None:
            if self._config.require_warrant:
                logger.warning(f"No warrant for activity {info.activity_type}, denying (require_warrant=True)")
                if self._config.on_denial == "raise" and not self._config.dry_run:
                    raise self._wrap_as_non_retryable(TemporalConstraintViolation(
                        tool=info.activity_type,
                        arguments={},
                        constraint="No warrant provided (require_warrant=True)",
                        warrant_id="none",
                    ))
                return await _deny_or_continue(
                    tool=info.activity_type,
                    reason="No warrant provided (require_warrant=True)",
                )
            else:
                logger.warning(
                    "Unauthenticated activity execution: %s in workflow %s "
                    "(require_warrant=False — no warrant presented)",
                    info.activity_type,
                    info.workflow_id,
                )
                return await self._next.execute_activity(input)

        # -- 5. Tool Resolution & Argument Extraction --
        tool_name = _warrant_tool_name_for_activity_type(
            self._config, info.activity_type, activity_fn
        )

        args: Dict[str, Any] = {}
        try:
            _validate_no_reserved_workflow_parameters(activity_fn)
            args = self._extract_arguments(input, headers)
            args = _add_workflow_scope(
                warrant,
                tool_name,
                args,
                getattr(info, "workflow_namespace", None),
                getattr(info, "workflow_id", None),
            )
            # Authorize the same values the workflow signed: structured
            # arguments (dicts, dataclasses, Pydantic models) are normalized
            # exactly as for PoP. The activity itself still receives ``input``.
            args = _normalize_args_for_pop(args)
        except TenuoArgNormalizationError as exc:
            self._emit_denial_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args={k: "[UNSUPPORTED]" for k in args},
                reason=str(exc),
                constraint="unsupported_argument",
                start_ns=start_ns,
                authorizer=self._authorizer,
                presented_chain=[warrant],
                pop_auth_args={},
            )
            if self._config.on_denial == "raise" and not self._config.dry_run:
                raise self._wrap_as_non_retryable(exc) from exc
            return await _deny_or_continue(tool=tool_name, reason=str(exc))
        except TenuoContextError as exc:
            self._emit_denial_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args=args,
                reason=str(exc),
                constraint="reserved_argument",
                start_ns=start_ns,
                authorizer=self._authorizer,
                presented_chain=[warrant],
                pop_auth_args=args,
            )
            if self._config.on_denial == "raise" and not self._config.dry_run:
                raise self._wrap_as_non_retryable(exc) from exc
            return await _deny_or_continue(tool=tool_name, reason=str(exc))

        # -- 6. Delegation Depth Limit --
        chain_depth = warrant.depth if hasattr(warrant, "depth") else 0
        if chain_depth > self._config.max_chain_depth:
            self._emit_denial_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args=args,
                reason=f"Chain depth {chain_depth} exceeds max {self._config.max_chain_depth}",
                constraint="max_chain_depth_exceeded",
                start_ns=start_ns,
                authorizer=self._authorizer,
                presented_chain=[warrant],
                pop_auth_args=args,
            )
            if self._config.on_denial == "raise" and not self._config.dry_run:
                raise self._wrap_as_non_retryable(ChainValidationError(
                    reason=f"Chain depth {chain_depth} exceeds max {self._config.max_chain_depth}",
                    depth=chain_depth,
                ))
            return await _deny_or_continue(
                tool=tool_name,
                reason=f"Chain depth {chain_depth} exceeds max {self._config.max_chain_depth}",
            )

        # -- 6b. Warrant-Chain Leaf Binding --
        chain = None
        chain_header = headers.get(TENUO_CHAIN_HEADER)
        if chain_header:
            try:
                from tenuo_core import decode_warrant_stack_base64 as _decode_stack

                chain = _decode_stack(chain_header.decode("utf-8"))
                _validate_chain_ends_with_warrant(
                    list(chain),
                    warrant,
                    operation="activity ingress",
                )
            except Exception as exc:
                reason = f"Invalid warrant chain header: {exc}"
                self._emit_denial_event(
                    info=info,
                    warrant=warrant,
                    tool=tool_name,
                    args=args,
                    reason=reason,
                    constraint="chain_header_invalid",
                    start_ns=start_ns,
                    authorizer=self._authorizer,
                    presented_chain=[warrant],
                    pop_auth_args=args,
                )
                if self._config.on_denial == "raise" and not self._config.dry_run:
                    raise self._wrap_as_non_retryable(ChainValidationError(
                        reason=reason,
                        depth=0,
                    )) from exc
                return await _deny_or_continue(tool=tool_name, reason=reason)

        # -- 7. Trusted-Root & Revocation Refresh --
        self._maybe_refresh_trusted_roots()
        try:
            self._maybe_refresh_revocation_list()
        except RevocationStateStale as exc:
            self._emit_denial_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args=args,
                reason=str(exc),
                constraint="revocation_state_stale",
                start_ns=start_ns,
                authorizer=self._authorizer,
                presented_chain=list(chain) if chain else [warrant],
                exc=exc,
            )
            raise self._wrap_as_retryable(exc) from exc

        if self._authorizer is None:
            from tenuo.exceptions import ConfigurationError
            # The Authorizer is built once in ``__init__``. If it's missing
            # the config is invalid; retrying won't make it appear. Wrap as
            # non-retryable so Temporal stops the activity immediately rather
            # than looping through every attempt in the retry policy.
            raise self._wrap_as_non_retryable(ConfigurationError(
                "Tenuo activity interceptor missing Authorizer; "
                "use TenuoPluginConfig with trusted_roots."
            ))

        # -- 8. OpenTelemetry Context Setup --
        _span_ctx: Any = None
        if _otel_available and _otel_trace is not None:
            _tracer = _otel_trace.get_tracer("tenuo.temporal")
            _span_ctx = _tracer.start_as_current_span("tenuo.authorize")
            _span_ctx.__enter__()
            _active_span = _otel_trace.get_current_span()
            _warrant_id_str = getattr(warrant, "id", "") or ""
            _active_span.set_attribute("tenuo.tool", tool_name)
            _active_span.set_attribute("tenuo.warrant_id", _warrant_id_str)
        else:
            _active_span = None

        # Phases 9–13 run inside a single try/except so every failure path
        # funnels into phase 14 for unified fail-closed error mapping.
        authorizer = self._authorizer
        pop_bytes = None
        try:
            # -- 9. Retry-Aware Authorizer Selection --
            if info.attempt > 1 and self._retry_authorizer is not None:
                authorizer = self._retry_authorizer
            else:
                if info.attempt > 1:
                    logger.debug(
                        "Activity '%s' is a retry (attempt=%d). If this fails with "
                        "PopVerificationError, set TenuoPluginConfig.retry_pop_max_windows "
                        "to accommodate Temporal's retry time offset "
                        "(e.g. 240 for about an hour on the past side).",
                        tool_name, info.attempt,
                    )
                authorizer = self._authorizer

            # -- 10. Proof-of-Possession Extraction --
            pop_header = headers.get(TENUO_POP_HEADER)
            if pop_header:
                try:
                    pop_bytes = base64.b64decode(pop_header, validate=True)
                except (binascii.Error, ValueError) as _e:
                    # A malformed base64 PoP header must surface as a
                    # non-retryable auth failure, not a raw exception that
                    # Temporal would retry forever.
                    raise PopVerificationError(
                        reason=f"Malformed PoP header (base64 decode failed): {_e}",
                        activity_name=tool_name,
                    ) from _e

            # A task without PoP is denied before the approval step, so a
            # copied warrant header alone can never reach approval_handler.
            # Same wire category as every other PoP failure; the signature
            # itself is verified in step 11.
            if pop_bytes is None:
                raise PopVerificationError(
                    reason="Missing proof-of-possession signature",
                    activity_name=tool_name,
                )

            # -- 11. Cryptographic PoP Preflight --
            # A syntactically valid PoP header is not proof of possession. Go
            # directly to the Rust authorizer first: ``verify_inbound_call``
            # evaluates approval gates before entering the core, so using it
            # alone as a preflight would let an invalid signature look like an
            # approval-required call.
            from tenuo._enforcement import parents_from_presented_chain, verify_inbound_call
            from tenuo._pop_canonicalize import constraint_view
            from tenuo.runtime import bind_runtime, get_runtime
            from tenuo.runtime import apply_runtime_revocation

            runtime = getattr(self._config, "runtime", None) or get_runtime()
            presented_parents = parents_from_presented_chain(chain, warrant)
            full_chain = list(presented_parents) + [warrant]
            constraint_args = constraint_view(args, tool_name, full_chain)
            # Values the activity will use for parameters the workflow left
            # out. The warrant checks the ones it marks optional as if they were sent.
            from tenuo._defaults import positional_defaults

            tool_defaults = (
                positional_defaults(activity_fn, getattr(input, "args", ()) or ())
                if activity_fn is not None
                else {}
            )
            with bind_runtime(runtime):
                apply_runtime_revocation(authorizer)
                try:
                    # Verify the chain separately so a bad warrant signature is
                    # not mislabeled as a bad holder PoP (both use the core's
                    # SignatureInvalid exception type).
                    authorizer.verify_chain(full_chain)
                    if constraint_args != args:
                        authorizer.check_chain_with_pop_args(
                            full_chain,
                            tool_name,
                            args,
                            constraint_args,
                            signature=pop_bytes,
                            approvals=[],
                        )
                    else:
                        authorizer.check_chain(
                            full_chain,
                            tool_name,
                            args,
                            signature=pop_bytes,
                            approvals=[],
                        )
                except (ApprovalGateTriggered, InsufficientApprovals):
                    # Reaching the approval gate proves that all preceding core
                    # checks, including holder PoP verification, succeeded.
                    pass
                except (SignatureInvalid, MissingSignature) as pop_exc:
                    raise PopVerificationError(
                        reason=str(pop_exc),
                        activity_name=tool_name,
                    ) from pop_exc

                # Preserve the shared Python policy checks and its structured
                # result mapping after cryptographic identity is established.
                preflight = verify_inbound_call(
                    tool_name=tool_name,
                    tool_args=args,
                    warrant=warrant,
                    pop_signature=pop_bytes,
                    authorizer=authorizer,
                    warrant_chain=presented_parents,
                    approvals=[],
                    defaults=tool_defaults,
                    apply_observe=False,
                )

            approval_needed = preflight.error_type in ("approval_required", "insufficient_approvals")
            from tenuo.config import should_block_violation

            if (
                not preflight.allowed
                and not approval_needed
                and not should_block_violation()
            ):
                with bind_runtime(runtime):
                    preflight = verify_inbound_call(
                        tool_name=tool_name,
                        tool_args=args,
                        warrant=warrant,
                        pop_signature=pop_bytes,
                        authorizer=authorizer,
                        warrant_chain=presented_parents,
                        approvals=[],
                        defaults=tool_defaults,
                    )
            if not preflight.allowed and not approval_needed:
                if preflight.error_type == "invalid_pop":
                    raise PopVerificationError(
                        reason=preflight.denial_reason or "Invalid proof-of-possession",
                        activity_name=tool_name,
                    )
                preflight.raise_if_denied()

            # -- 12. Multi-Sig Approval Resolution --
            # Only a cryptographically authenticated caller can reach an
            # approval handler or cause supplied approvals to be parsed.
            supplied_approvals = bool(headers.get(TENUO_APPROVALS_HEADER))
            if approval_needed and (supplied_approvals or should_block_violation()):
                gate_approvals = await self._resolve_approval_gate_approvals(
                    warrant, tool_name, args, headers,
                )
                with bind_runtime(runtime):
                    enforcement = verify_inbound_call(
                        tool_name=tool_name,
                        tool_args=args,
                        warrant=warrant,
                        pop_signature=pop_bytes,
                        authorizer=authorizer,
                        warrant_chain=presented_parents,
                        approvals=gate_approvals,
                        defaults=tool_defaults,
                    )
            elif approval_needed:
                with bind_runtime(runtime):
                    enforcement = verify_inbound_call(
                        tool_name=tool_name,
                        tool_args=args,
                        warrant=warrant,
                        pop_signature=pop_bytes,
                        authorizer=authorizer,
                        warrant_chain=presented_parents,
                        approvals=[],
                        defaults=tool_defaults,
                    )
            else:
                enforcement = preflight

            # -- 13. Final Authorization Evaluation --
            if not enforcement.allowed:
                if enforcement.error_type == "invalid_pop":
                    raise PopVerificationError(
                        reason=enforcement.denial_reason or "Invalid proof-of-possession",
                        activity_name=tool_name,
                    )
                enforcement.raise_if_denied()
            chain_result = enforcement.chain_result

            # -- 14. Replay Deduplication --
            if info.attempt <= 1:
                base_dedup = warrant.dedup_key(tool_name, args)
                dedup_key = (
                    f"{base_dedup}:{info.workflow_id}:"
                    f"{info.workflow_run_id}:{info.activity_id}"
                )
                now = datetime.now(timezone.utc).timestamp()
                ttl = float(warrant.dedup_ttl_secs())
                self._pop_dedup_store.check_pop_replay(
                    dedup_key, now, ttl, activity_name=tool_name
                )

            if _active_span is not None:
                _active_span.set_attribute("tenuo.decision", "allow")
                _active_span.set_attribute("tenuo.constraint_violated", "")

        # -- 15. Fail-Closed Error Mapping & Tracing --
        except (
            TemporalConstraintViolation,
            PopVerificationError,
            ChainValidationError,
            WarrantExpired,
            ApprovalGateTriggered,
            InsufficientApprovals,
            ToolNotAuthorized,
            ConstraintViolation,
            InvalidApproval,
            ApprovalExpired,
            RevokedError,
        ) as auth_exc:
            # Approval, tool, constraint, and revocation errors are listed
            # explicitly so they reach the wire with their own
            # ``ApplicationError.type`` via ``_error_type_for_wire`` rather than
            # being collapsed into a generic ``TemporalConstraintViolation``.
            self._emit_denial_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args=args,
                reason=str(auth_exc),
                constraint=_constraint_label_from_auth_exc(auth_exc),
                start_ns=start_ns,
                authorizer=authorizer,
                presented_chain=list(chain) if chain else [warrant],
                verified_pop=pop_bytes,
                pop_auth_args=args,
                exc=auth_exc,
            )
            if _active_span is not None:
                _active_span.set_attribute("tenuo.decision", "deny")
                _active_span.set_attribute("tenuo.constraint_violated", "")
                if _span_ctx is not None:
                    _span_ctx.__exit__(None, None, None)
                    _span_ctx = None
            # Honor dry_run / on_denial like the generic branch below, but keep
            # raising ``auth_exc`` itself so it reaches the wire with its own
            # ``ApplicationError.type`` rather than a generic
            # ``TemporalConstraintViolation``. In dry-run mode the activity still
            # executes (shadow); in ``log`` mode it is denied without raising.
            if self._config.on_denial == "raise" and not self._config.dry_run:
                raise self._wrap_as_non_retryable(auth_exc) from auth_exc
            return await _deny_or_continue(tool=tool_name, reason=str(auth_exc))
        except _ApprovalHandlerRetry as retry:
            # No authorization decision or activity dispatch: preserve the
            # handler's retry policy for pending approval or transient failure.
            logger.info("Activity '%s' approval handler requested retry: %s", tool_name, retry.error)
            raise retry.error from None
        except Exception as e:
            try:
                from tenuo.exceptions import TenuoError as _TenuoError
                from tenuo.exceptions import ExpiredError as _ExpiredError
            except ImportError:
                _TenuoError = TenuoTemporalError  # type: ignore[assignment, misc]
                _ExpiredError = type(None)  # type: ignore[assignment, misc]

            if isinstance(e, (_TenuoError, TenuoTemporalError)):
                self._emit_denial_event(
                    info=info,
                    warrant=warrant,
                    tool=tool_name,
                    args=args,
                    reason=str(e),
                    start_ns=start_ns,
                    authorizer=authorizer,
                    presented_chain=list(chain) if chain else [warrant],
                    verified_pop=pop_bytes,
                    pop_auth_args=args,
                    exc=e,
                )
                if _active_span is not None:
                    _active_span.set_attribute("tenuo.decision", "deny")
                    _active_span.set_attribute("tenuo.constraint_violated", str(e))
                    if _otel_available and _otel_trace is not None:
                        _active_span.set_status(
                            _otel_trace.Status(_otel_trace.StatusCode.ERROR, str(e))
                        )
                    if _span_ctx is not None:
                        _span_ctx.__exit__(None, None, None)
                        _span_ctx = None
                if self._config.on_denial == "raise" and not self._config.dry_run:
                    if isinstance(e, _ExpiredError):
                        expired_at = getattr(e, "details", {}).get("expired_at")
                        raise self._wrap_as_non_retryable(WarrantExpired(
                            warrant_id=getattr(warrant, "id", ""),
                            expired_at=datetime.fromisoformat(expired_at) if expired_at else datetime.now(timezone.utc),
                        )) from e
                    raise self._wrap_as_non_retryable(TemporalConstraintViolation(
                        tool=tool_name,
                        arguments=args,
                        constraint=str(e),
                        warrant_id=warrant.id,
                    )) from e
                return await _deny_or_continue(tool=tool_name, reason=str(e))
            else:
                if _active_span is not None and _span_ctx is not None:
                    _span_ctx.__exit__(None, None, None)
                    _span_ctx = None
                logger.error(
                    f"Internal error during authorization for {tool_name}: {e}",
                    exc_info=True,
                )
                # Fail closed and non-retryable. A non-Tenuo exception here
                # usually means a bug in the interceptor, a custom
                # ``PopDedupStore`` / ``Authorizer`` raising an unexpected
                # type, or a tenuo_core error that isn't in the class list
                # above. Temporal's default retry policy would otherwise
                # retry this activity until the policy gives up, re-running
                # the same failing path over and over. Stopping on the first
                # attempt surfaces the bug loudly instead of burning through
                # retries.
                raise self._wrap_as_non_retryable(
                    TemporalConstraintViolation(
                        tool=tool_name,
                        arguments=args,
                        constraint=(
                            f"Internal authorization error: "
                            f"{type(e).__name__}: {e}"
                        ),
                        warrant_id=getattr(warrant, "id", None) or "<unknown>",
                    )
                ) from e
        finally:
            if _span_ctx is not None:
                _span_ctx.__exit__(None, None, None)

        # -- 15. Emit Decision + Dispatch Activity --
        # Observe mode executes the activity, but its telemetry and receipt
        # must remain a denial rather than being rewritten as an ALLOW.
        if getattr(enforcement, "observed", False):
            self._emit_denial_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args=args,
                reason=enforcement.denial_reason or "Authorization denied",
                constraint=enforcement.constraint_violated,
                start_ns=start_ns,
                authorizer=enforcement.authorizer or authorizer,
                presented_chain=list(chain) if chain else [warrant],
                verified_pop=enforcement.verified_pop or pop_bytes,
                pop_auth_args=enforcement.pop_auth_args or args,
                error_type=enforcement.error_type,
                observed=True,
            )
        else:
            self._emit_allow_event(
                info=info,
                warrant=warrant,
                tool=tool_name,
                args=args,
                start_ns=start_ns,
                chain_result=chain_result,
                authorizer=authorizer,
                presented_chain=list(chain) if chain else [warrant],
                verified_pop=pop_bytes,
                pop_auth_args=args,
            )

        with _activity_idempotency_context(
            str(warrant.id),
            str(info.workflow_run_id),
            str(info.activity_id),
        ):
            return await self._next.execute_activity(input)

    async def _resolve_approval_gate_approvals(
        self,
        warrant: Any,
        tool_name: str,
        args: Dict[str, Any],
        headers: Dict[str, bytes],
    ) -> Optional[List[Any]]:
        """Evaluate warrant approval gates and collect approvals when a gate fires."""
        from tenuo_core import evaluate_approval_gates as _evaluate_approval_gates

        if not _evaluate_approval_gates(warrant, tool_name, args):
            return None

        # A call the warrant does not grant is never sent for approval. Returning
        # no approvals lets the authorization step below deny it with the reason.
        from tenuo._enforcement import _denial_before_approval

        if _denial_before_approval(warrant, tool_name, args) is not None:
            return None

        from tenuo_core import SignedApproval as CoreSignedApproval

        raw_approvals_header = headers.get(TENUO_APPROVALS_HEADER)
        if raw_approvals_header:
            try:
                approvals_list = json.loads(raw_approvals_header)
                return [
                    CoreSignedApproval.from_bytes(base64.b64decode(a))
                    for a in approvals_list
                ]
            except Exception as exc:
                raise InvalidApproval(
                    f"Malformed x-tenuo-approvals header: {exc}",
                ) from exc

        from tenuo_core import py_compute_request_hash as _compute_hash
        from tenuo.approval import ApprovalRequest

        holder_key = getattr(warrant, "holder_key", None)
        warrant_id = getattr(warrant, "id", "") or ""
        request_hash = _compute_hash(warrant_id, tool_name, args, holder_key)
        request = ApprovalRequest.for_warrant_gate(
            tool_name,
            args,
            warrant,
            request_hash,
            holder_key=holder_key,
        )

        handler = self._config.approval_handler if self._config else None
        if handler is not None:
            from temporalio.exceptions import ApplicationError

            try:
                result = handler(request)
                if _inspect.isawaitable(result):
                    result = await result
            except ApplicationError as exc:
                # Pending approvals and transient approval-service failures can
                # request a retry. Only errors from the handler get this treatment;
                # authorization failures below remain non-retryable.
                if exc.non_retryable:
                    raise
                raise _ApprovalHandlerRetry(exc) from exc

            collected = result if isinstance(result, list) else [result]

            approvers = warrant.required_approvers()
            threshold = warrant.approval_threshold()
            from tenuo_core import verify_approvals as _verify
            _verify(request_hash, collected, approvers, threshold)

            return collected

        raise ApprovalGateTriggered(
            tool=tool_name,
            message=request.message,
            hint=(
                "No approvals available — set approval_handler on "
                "TenuoPluginConfig or supply x-tenuo-approvals header"
            ),
        )

    def _extract_arguments(
        self, input: Any, headers: Optional[Dict[str, bytes]] = None,
    ) -> Dict[str, Any]:
        """Name the activity's positional arguments for authorization.

        Names come from the function this worker dispatches. The caller's
        ``x-tenuo-arg-keys`` header states the names it signed; it must agree
        with the worker's own names, or be the positional ``arg0, arg1, ...``
        form without reassigning a worker parameter. Without a function
        reference, only canonical positional names can be verified. Any
        ambiguous header raises :class:`TenuoContextError`.
        """
        args: Sequence[Any] = getattr(input, "args", ()) or ()
        activity_fn = getattr(input, "fn", None)
        derived = _args_to_dict_by_fn(args, activity_fn) if activity_fn is not None and args else None

        if headers and TENUO_ARG_KEYS_HEADER in headers:
            try:
                decoded = headers[TENUO_ARG_KEYS_HEADER].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise TenuoContextError(
                    "Malformed x-tenuo-arg-keys header; expected UTF-8."
                ) from exc
            keys = [] if decoded == "" else decoded.split(",")
            positional = [f"arg{i}" for i in range(len(args))]
            if len(keys) != len(args) or len(set(keys)) != len(keys) or not all(keys):
                raise TenuoContextError(
                    "Malformed x-tenuo-arg-keys header; expected one unique, "
                    "non-empty name per argument."
                )
            if derived is not None:
                if keys == list(derived.keys()):
                    return derived
                if keys == positional:
                    if any(name in positional and name != positional[i] for i, name in enumerate(derived)):
                        raise TenuoContextError(
                            "Activity argument binding mismatch: positional x-tenuo-arg-keys "
                            "would reassign a declared worker parameter name."
                        )
                    return dict(zip(positional, args))
            else:
                if keys == positional:
                    return dict(zip(keys, args))
                raise TenuoContextError(
                    "Cannot validate named x-tenuo-arg-keys without the dispatched "
                    "activity function; use positional argument names."
                )
            raise TenuoContextError(
                "Activity argument binding mismatch: x-tenuo-arg-keys does not "
                "name the arguments this worker dispatches."
            )

        if derived is not None:
            return derived

        if len(args) == 1 and isinstance(args[0], dict):
            return args[0]

        return {f"arg{i}": arg for i, arg in enumerate(args)}

    def _redact_args(self, args: Dict[str, Any]) -> Dict[str, Any]:
        """Redact argument values for logging."""
        if not self._config.redact_args_in_logs:
            return args
        return {k: "[REDACTED]" for k in args.keys()}

    def _emit_allow_event(
        self,
        info: Any,
        warrant: Any,
        tool: str,
        args: Dict[str, Any],
        start_ns: Optional[int] = None,
        chain_result: Optional[Any] = None,
        authorizer: Optional[Any] = None,
        presented_chain: Optional[List[Any]] = None,
        verified_pop: Optional[bytes] = None,
        pop_auth_args: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Emit audit event for allowed action."""
        import time
        latency_s = (time.perf_counter_ns() - start_ns) / 1e9 if start_ns else 0.0

        if self._config.metrics is not None:
            wf_type = getattr(info, "workflow_type", "")
            self._config.metrics.record_authorized(
                tool=tool,
                workflow_type=wf_type,
                latency_seconds=latency_s,
            )

        from tenuo._enforcement import EnforcementResult
        latency_us = int(latency_s * 1e6)
        res = EnforcementResult(
            allowed=True,
            tool=tool,
            # Respect ``redact_args_in_logs`` for the control-plane sink
            # just like the in-process audit callback below; otherwise a
            # user setting the flag still leaks plaintext arguments
            # off-host.
            arguments=self._redact_args(args),
            warrant_id=getattr(warrant, "id", None),
            chain_result=chain_result,
            authorizer=authorizer,
            presented_chain=presented_chain,
            verified_pop=verified_pop,
            pop_auth_args=pop_auth_args if pop_auth_args is not None else args,
        )
        try:
            from tenuo.receipts import collect_enforcement_receipt

            collect_enforcement_receipt(
                res, chain_result, runtime=getattr(self._config, "runtime", None)
            )
        except Exception:
            logger.warning("runtime receipt collection failed for '%s'", tool, exc_info=True)
        if self._config.control_plane:
            try:
                self._config.control_plane.emit_for_enforcement(
                    res, chain_result=chain_result, latency_us=latency_us
                )
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", tool, exc_info=True)

        if not self._config.audit_allow or not self._config.audit_callback:
            return

        event = TemporalAuditEvent(
            workflow_id=info.workflow_id,
            workflow_type=info.workflow_type,
            workflow_run_id=info.workflow_run_id,
            activity_name=info.activity_type,
            activity_id=info.activity_id,
            task_queue=info.task_queue,
            decision="ALLOW",
            tool=tool,
            arguments=self._redact_args(args),
            warrant_id=warrant.id,
            warrant_expires_at=warrant.expires_at(),
            warrant_capabilities=list(warrant.tools or []),
            tenuo_version=self._version,
        )

        try:
            self._config.audit_callback(event)
        except Exception as e:
            # Match the control-plane error path: include ``exc_info=True``
            # so stack traces reach operator dashboards. An ALLOW-path audit
            # failure is an availability issue; logging with a traceback
            # makes it diagnosable rather than a one-line mystery.
            logger.error(
                "Audit callback failed for ALLOW event (tool=%s): %s",
                tool, e, exc_info=True,
            )

    def _emit_malformed_warrant_denial_event(
        self,
        info: Any,
        reason: str,
        start_ns: Optional[int] = None,
    ) -> None:
        """Emit a DENY audit event for an activity that was rejected before
        warrant extraction succeeded (e.g. non-CBOR bytes, wrong compressed
        flag, truncated payload). The warrant object is unavailable, so
        warrant-derived fields carry explicit ``"<malformed>"`` / ``None``
        placeholders so operators can filter on this denial class in their
        audit pipeline.
        """
        import time
        latency_s = (time.perf_counter_ns() - start_ns) / 1e9 if start_ns else 0.0

        if self._config.metrics is not None:
            wf_type = getattr(info, "workflow_type", "")
            self._config.metrics.record_denied(
                tool=info.activity_type,
                reason=reason,
                workflow_type=wf_type,
                latency_seconds=latency_s,
            )

        if not self._config.audit_deny or not self._config.audit_callback:
            return

        event = TemporalAuditEvent(
            workflow_id=info.workflow_id,
            workflow_type=info.workflow_type,
            workflow_run_id=info.workflow_run_id,
            activity_name=info.activity_type,
            activity_id=info.activity_id,
            task_queue=info.task_queue,
            decision="DENY",
            tool=info.activity_type,
            arguments={},
            warrant_id="<malformed>",
            warrant_expires_at=None,
            warrant_capabilities=[],
            denial_reason=reason,
            constraint_violated="malformed_warrant_header",
            tenuo_version=self._version,
        )

        try:
            self._config.audit_callback(event)
        except Exception as e:
            logger.error(
                "Audit callback failed for malformed-warrant DENY event "
                "(activity=%s, reason=%s): %s",
                info.activity_type, reason, e, exc_info=True,
            )

    def _emit_denial_event(
        self,
        info: Any,
        warrant: Any,
        tool: str,
        args: Dict[str, Any],
        reason: str,
        constraint: Optional[str] = None,
        start_ns: Optional[int] = None,
        authorizer: Optional[Any] = None,
        presented_chain: Optional[List[Any]] = None,
        verified_pop: Optional[bytes] = None,
        pop_auth_args: Optional[Dict[str, Any]] = None,
        exc: Optional[BaseException] = None,
        error_type: Optional[str] = None,
        observed: bool = False,
    ) -> None:
        """Emit audit event for denied action."""
        import time
        latency_s = (time.perf_counter_ns() - start_ns) / 1e9 if start_ns else 0.0

        if self._config.metrics is not None:
            wf_type = getattr(info, "workflow_type", "")
            self._config.metrics.record_denied(
                tool=tool,
                reason=reason,
                workflow_type=wf_type,
                latency_seconds=latency_s,
            )

        from tenuo._enforcement import EnforcementResult
        latency_us = int(latency_s * 1e6)
        res = EnforcementResult(
            allowed=observed,
            tool=tool,
            # See parity comment in ``_emit_allow_event``.
            arguments=self._redact_args(args),
            denial_reason=reason,
            constraint_violated=constraint,
            warrant_id=getattr(warrant, "id", None),
            authorizer=authorizer,
            presented_chain=presented_chain if presented_chain is not None else (
                [warrant] if warrant is not None else None
            ),
            verified_pop=verified_pop,
            pop_auth_args=pop_auth_args if pop_auth_args is not None else args,
            error_type=_activity_denial_error_type(
                exc=exc, constraint=constraint, error_type=error_type
            ),
            observed=observed,
        )
        try:
            from tenuo.receipts import collect_enforcement_receipt

            collect_enforcement_receipt(
                res, runtime=getattr(self._config, "runtime", None)
            )
        except Exception:
            logger.warning("runtime receipt collection failed for '%s'", tool, exc_info=True)
        if self._config.control_plane:
            warrant_stack_b64 = None
            try:
                from tenuo_core import encode_warrant_stack
                warrant_stack_b64 = encode_warrant_stack([warrant])
            except Exception:
                logger.debug(
                    "encode_warrant_stack failed for denial audit; "
                    "proceeding without warrant_stack_override",
                    exc_info=True,
                )
            try:
                self._config.control_plane.emit_for_enforcement(
                    res, chain_result=None, latency_us=latency_us,
                    warrant_stack_override=warrant_stack_b64,
                )
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", tool, exc_info=True)

        if not self._config.audit_deny or not self._config.audit_callback:
            return

        event = TemporalAuditEvent(
            workflow_id=info.workflow_id,
            workflow_type=info.workflow_type,
            workflow_run_id=info.workflow_run_id,
            activity_name=info.activity_type,
            activity_id=info.activity_id,
            task_queue=info.task_queue,
            decision="DENY",
            tool=tool,
            arguments=self._redact_args(args),
            warrant_id=warrant.id,
            warrant_expires_at=warrant.expires_at(),
            warrant_capabilities=list(warrant.tools or []),
            denial_reason=reason,
            constraint_violated=constraint,
            tenuo_version=self._version,
        )

        try:
            self._config.audit_callback(event)
        except Exception as e:
            # DENY-path audit loss is compliance-sensitive; include a full
            # traceback so operators can diagnose the callback bug and
            # recover the dropped record from log aggregation.
            logger.error(
                "Audit callback failed for DENY event (tool=%s, reason=%s): %s",
                tool, reason, e, exc_info=True,
            )
