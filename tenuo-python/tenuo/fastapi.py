"""
FastAPI integration for Tenuo.

Provides dependencies and utilities for protecting FastAPI routes with Tenuo authorization.

Usage:
    from fastapi import FastAPI, Depends
    from tenuo.fastapi import TenuoGuard, SecurityContext, configure_tenuo

    app = FastAPI()
    configure_tenuo(app, trusted_issuers=[issuer_pubkey])

    @app.get("/search")
    async def search(
        query: str,
        ctx: SecurityContext = Depends(TenuoGuard("search"))
    ):
        # ctx.warrant is verified
        # ctx.args contains extracted arguments
        return {"results": [...]}
"""

import base64
import inspect
import logging
import threading
import types
import typing
import uuid

from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Iterable, Iterator, List, Optional, Tuple, Union

from tenuo_core import PublicKey, Warrant  # type: ignore[import-untyped]

from tenuo._enforcement import EnforcementResult
from tenuo.approval import ApprovalRequired
from tenuo.exceptions import (
    ApprovalGateTriggered,
    ConfigurationError,
    DeserializationError,
    ErrorCode,
    InsufficientApprovals,
    TenuoError,
)

logger = logging.getLogger("tenuo.fastapi")


# Use string forward refs or try import, FastAPI must be installed
try:
    from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request, status
    from fastapi.concurrency import run_in_threadpool
    from fastapi.responses import JSONResponse, Response
    from fastapi.security import APIKeyHeader

    FASTAPI_AVAILABLE = True
except ImportError:
    # Allow import for type checking if needed, but raise at runtime use
    FastAPI = Any  # type: ignore
    APIRouter = object  # type: ignore  # SecureAPIRouter raises ImportError at construction
    Header = Any  # type: ignore
    HTTPException = Any  # type: ignore
    def Depends(dep):  # type: ignore  # noqa: E301
        return None
    Request = Any  # type: ignore
    status = Any  # type: ignore
    JSONResponse = Any  # type: ignore
    Response = Any  # type: ignore
    run_in_threadpool = Any  # type: ignore
    APIKeyHeader = Any  # type: ignore
    FASTAPI_AVAILABLE = False


# Use the canonical header name from tenuo_core; fall back to the literal if the
# version in the environment doesn't export it yet.
try:
    from tenuo_core import WARRANT_HEADER as _WARRANT_HEADER  # type: ignore[attr-defined]
except ImportError:
    _WARRANT_HEADER = "X-Tenuo-Warrant"

X_TENUO_WARRANT: str = _WARRANT_HEADER
X_TENUO_POP = "X-Tenuo-PoP"
X_TENUO_APPROVALS = "X-Tenuo-Approvals"

# Reusable security scheme for Swagger UI (only if FastAPI available)
if FASTAPI_AVAILABLE:
    api_key_header = APIKeyHeader(name=X_TENUO_WARRANT, auto_error=False)
else:
    api_key_header = None  # type: ignore[assignment]


# =============================================================================
# Configuration
# =============================================================================

# Legacy fallback for requests without app-local configuration
_config: Dict[str, Any] = {
    "trusted_issuers": [],
    "runtime": None,
    "strict": False,
    "error_handler": None,
    "expose_error_details": False,  # SECURITY: keep False in production
}


def configure_tenuo(
    app: Any,  # FastAPI
    *,
    trusted_issuers: Optional[List[PublicKey]] = None,
    runtime: Optional[Any] = None,
    strict: bool = False,
    exempt: Iterable[str] = (),
    error_handler: Optional[Callable[[Exception], Any]] = None,
    expose_error_details: bool = False,
) -> None:
    """
    Configure Tenuo for a FastAPI application.

    Args:
        app: FastAPI application instance
        trusted_issuers: List of trusted issuer public keys for chain verification
        runtime: Optional holder ``Runtime``. When set, inbound verify uses its
            authorizer, signed revocation list, and receipt outbox. Roots fall
            back to ``runtime.trusted_roots`` when ``trusted_issuers`` is omitted.
        strict: If True, the app refuses to start (``ConfigurationError`` at
            startup) while any route lacks a ``TenuoGuard`` dependency, directly
            or through ``SecureAPIRouter``, router or app dependencies. Plain
            Starlette routes and mounts cannot carry a guard, so they fail too.
            ``require_warrant`` only checks that headers are present and does
            not count. Checked after startup hooks, before serving requests.
        exempt: Paths ``strict`` skips, matched exactly (a mount by its mount
            path). The app's OpenAPI and docs routes are always exempt; add
            public routes such as ``/health`` here.
        error_handler: Called with each ``TenuoError`` the app handles. If it
            returns (or awaits to) a ``Response``, that response is sent;
            otherwise the default JSON error response is used.
        expose_error_details: If True, include constraint details in error responses.
                              SECURITY: Keep False in production to prevent information leakage.

    Usage:
        from tenuo.fastapi import configure_tenuo

        app = FastAPI()
        configure_tenuo(
            app,
            trusted_issuers=[issuer_key.public_key],
            strict=True,
            expose_error_details=False,  # Default, recommended for production
        )
    """
    global _config
    if runtime is not None and not trusted_issuers:
        trusted_issuers = list(runtime.trusted_roots)
    config: Dict[str, Any] = {
        "trusted_issuers": list(trusted_issuers or []),
        "runtime": runtime,
        "strict": strict,
        "error_handler": error_handler,
        "expose_error_details": expose_error_details,
    }
    # Keep the legacy fallback separate from every configured application's state.
    _config = {**config, "trusted_issuers": list(config["trusted_issuers"])}

    if hasattr(app, "state"):
        app.state.tenuo_config = config
        app.state.tenuo_strict_enabled = strict

    if strict:
        _install_strict_route_check(app, exempt)

    if not hasattr(app, "exception_handler"):
        return

    # Register global exception handler for TenuoError
    @app.exception_handler(TenuoError)
    async def tenuo_error_handler(request: Request, exc: TenuoError):
        """Handle TenuoError exceptions with canonical wire codes."""
        if error_handler is not None:
            if _is_async_callable(error_handler):
                custom = error_handler(exc)
            else:
                custom = await run_in_threadpool(error_handler, exc)
            if inspect.isawaitable(custom):
                custom = await custom
            if isinstance(custom, Response):
                return custom
        wire_code = exc.get_wire_code()
        if wire_code in (ErrorCode.INSUFFICIENT_APPROVALS, ErrorCode.APPROVAL_GATE_TRIGGERED):
            http_status = status.HTTP_409_CONFLICT
        else:
            http_status = exc.get_http_status()
        return JSONResponse(
            status_code=http_status,
            content={
                "error": exc.get_wire_name(),
                "error_code": wire_code,
                "message": str(exc),
                "details": exc.details if expose_error_details else {},
            },
        )


def _iter_app_routes(app: Any) -> Iterator[Any]:
    """Yield every route the app serves, with prefixes and included-router deps applied.

    Newer FastAPI versions include routers lazily, so ``app.routes`` holds router
    references; ``iter_route_contexts`` expands them. Older versions copy
    included routes into ``app.routes`` directly.
    """
    try:
        from fastapi.routing import iter_route_contexts  # type: ignore[attr-defined]
    except ImportError:
        yield from app.routes
        return
    yield from iter_route_contexts(app.routes)


def _has_tenuo_guard(dependant: Any) -> bool:
    """True if a TenuoGuard appears anywhere in the dependency tree."""
    stack = [dependant]
    while stack:
        dep = stack.pop()
        if isinstance(getattr(dep, "call", None), TenuoGuard):
            return True
        stack.extend(getattr(dep, "dependencies", None) or [])
    return False


def _is_builtin_docs_route(app: Any, route: Any) -> bool:
    """Exempt FastAPI's docs handlers, not arbitrary routes at the same URLs."""
    endpoint = getattr(route, "endpoint", None)
    name = getattr(endpoint, "__name__", "")
    urls = {
        "openapi": getattr(app, "openapi_url", None),
        "swagger_ui_html": getattr(app, "docs_url", None),
        "swagger_ui_redirect": getattr(app, "swagger_ui_oauth2_redirect_url", None),
        "redoc_html": getattr(app, "redoc_url", None),
    }
    methods = set(getattr(route, "methods", None) or ())
    return (
        getattr(endpoint, "__module__", None) == FastAPI.__module__
        and getattr(endpoint, "__qualname__", None) == f"FastAPI.setup.<locals>.{name}"
        and urls.get(name) is not None
        and getattr(route, "path", None) == urls[name]
        and "GET" in methods
        and methods <= {"GET", "HEAD"}
    )


def _unguarded_routes(app: Any, exempt: Iterable[str]) -> List[str]:
    """Describe each non-exempt route without a TenuoGuard, e.g. ``"GET /items"``."""
    skip = {"/" if path == "" else path for path in exempt}
    found: List[Tuple[str, str]] = []
    for route in _iter_app_routes(app):
        path = getattr(route, "path", None)
        if path == "":
            path = "/"  # Starlette represents root mounts with an empty path.
        elif path is None:
            path = repr(route)
        if path in skip or _is_builtin_docs_route(app, route):
            continue
        dependant = getattr(route, "dependant", None)
        if dependant is not None and _has_tenuo_guard(dependant):
            continue
        methods = getattr(route, "methods", None)
        if methods:
            label = ",".join(sorted(m for m in methods if m != "HEAD") or sorted(methods))
        else:
            from starlette.routing import WebSocketRoute

            original_route = getattr(route, "original_route", route)
            label = "WEBSOCKET" if isinstance(original_route, WebSocketRoute) else "MOUNT"
        found.append((path, label))
    return [f"{label} {path}" for path, label in sorted(found)]


class _StrictRouteCheckMiddleware:
    """Validate the final route table before ASGI startup completes.

    Checking the completion message includes all app and included-router
    startup hooks, even routers included after ``configure_tenuo``. Raising
    here lets the router unwind its lifespans and report startup failure.
    HTTP and websocket requests pass through unchanged.
    """

    def __init__(self, app: Any, tenuo_app: Any) -> None:
        self.app = app
        self.tenuo_app = tenuo_app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            await self.app(scope, receive, send)
            return

        async def checked_send(message: Any) -> None:
            if message["type"] == "lifespan.startup.complete" and self.tenuo_app.state.tenuo_strict_enabled:
                unguarded = _unguarded_routes(self.tenuo_app, self.tenuo_app.state.tenuo_strict_exempt)
            else:
                unguarded = []
            if unguarded:
                raise ConfigurationError(
                    "strict=True: these routes have no TenuoGuard (add one, use SecureAPIRouter, "
                    "or list the path in exempt=): " + "; ".join(unguarded)
                )
            await send(message)

        await self.app(scope, receive, checked_send)


def _install_strict_route_check(app: Any, exempt: Iterable[str]) -> None:
    """Fail app startup while any non-exempt route lacks a TenuoGuard."""
    if not isinstance(app, FastAPI):
        raise ConfigurationError("strict=True needs a FastAPI app")
    app.state.tenuo_strict_exempt = list(exempt)
    if not getattr(app.state, "tenuo_strict_installed", False):
        app.add_middleware(_StrictRouteCheckMiddleware, tenuo_app=app)
        app.state.tenuo_strict_installed = True


def get_tenuo_config() -> Dict[str, Any]:
    """Get the current Tenuo configuration."""
    return _config


# =============================================================================
# SecurityContext - returned by TenuoGuard
# =============================================================================


@dataclass
class SecurityContext:
    """
    Security context returned by TenuoGuard dependency.

    Contains the verified warrant and extracted arguments.

    Attributes:
        warrant: The verified Warrant object
        args: Dictionary of extracted arguments (path + query params)
        tool: The tool name this context was verified for
        idempotency_key: Key naming this approved authorization, or ``None``
            when the call carried no approvals. Read it here rather than from
            ``current_idempotency_key()``: FastAPI runs this guard in a
            threadpool, so its context does not reach an async endpoint.
    """

    warrant: Warrant
    args: Dict[str, Any]
    tool: str
    idempotency_key: Optional[str] = None

    @property
    def holder(self) -> str:
        """Get the warrant holder's public key (base64)."""
        return str(self.warrant.authorized_holder)

    @property
    def issuer(self) -> str:
        """Get the warrant issuer's public key (base64)."""
        return str(self.warrant.issuer)

    @property
    def is_expired(self) -> bool:
        """Check if the warrant has expired."""
        return self.warrant.is_expired()


# =============================================================================
# Dependencies
# =============================================================================

# Guard all FastAPI-dependent code to prevent import errors when FastAPI not installed
if FASTAPI_AVAILABLE:

    def get_warrant_header(
        request: Request,
        x_tenuo_warrant: Optional[str] = Header(None, alias=X_TENUO_WARRANT),
    ) -> Optional[Warrant]:
        """
        FastAPI dependency to extract and parse the X-Tenuo-Warrant header.

        Supports both a plain base64-encoded warrant and a WarrantStack (CBOR
        array of warrants, also base64-encoded).  When a multi-warrant stack is
        detected the parent warrants are stored in ``request.state.tenuo_parents``
        so that ``TenuoGuard`` can pass the full chain to ``Authorizer.check_chain``.

        Returns None if the header is absent.  Raises HTTP 400 on invalid format.
        """
        if not x_tenuo_warrant:
            return None

        # --- Try WarrantStack decode first --------------------------------
        try:
            from tenuo_core import decode_warrant_stack_base64  # type: ignore[attr-defined]

            warrants = decode_warrant_stack_base64(x_tenuo_warrant)
            if len(warrants) > 1:
                # Multi-warrant stack: parents lead, leaf is last
                request.state.tenuo_parents = warrants[:-1]
                return warrants[-1]
            elif warrants:
                request.state.tenuo_parents = []
                return warrants[0]
        except Exception:
            pass  # Not a WarrantStack — fall through to single-warrant decode

        # --- Fall back to plain single-warrant decode ---------------------
        try:
            request.state.tenuo_parents = []
            return Warrant.from_base64(x_tenuo_warrant)
        except DeserializationError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid X-Tenuo-Warrant header: {str(e)}",
            )
        except TenuoError:
            raise
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid X-Tenuo-Warrant header: {str(e)}",
            )

    def require_warrant(
        request: Request,
        warrant: Optional[Warrant] = Depends(get_warrant_header),
        x_tenuo_pop: Optional[str] = Header(None, alias=X_TENUO_POP),
    ) -> Warrant:
        """
        FastAPI dependency that REQUIRES a valid warrant and PoP signature.

        Note: This is a basic dependency that only validates presence.
        For full tool-specific authorization, use TenuoGuard(tool_name).

        Usage:
            @app.get("/items")
            def read_items(warrant: Warrant = Depends(require_warrant)):
                # Manual authorization required
                ...
        """
        if not warrant:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Tenuo-Warrant header",
                headers={"WWW-Authenticate": "Tenuo"},
            )

        if not x_tenuo_pop:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-Tenuo-PoP header",
                headers={"WWW-Authenticate": "Tenuo"},
            )

        return warrant


else:
    # Stub functions when FastAPI not available.
    # These stubs have different signatures because they only raise ImportError.
    # This is the standard pattern for optional dependencies.
    def get_warrant_header(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
        raise ImportError("FastAPI is not installed. Install with: uv pip install fastapi")

    def require_warrant(*args: Any, **kwargs: Any) -> Any:  # type: ignore[misc]
        raise ImportError("FastAPI is not installed. Install with: uv pip install fastapi")


# =============================================================================
# TenuoGuard - Main authorization dependency
# =============================================================================


class TenuoGuard:
    """
    FastAPI dependency that verifies Tenuo authorization for a specific tool.

    Returns a SecurityContext with the verified warrant and extracted args.

    Usage:
        @app.get("/search")
        async def search(
            query: str,
            ctx: SecurityContext = Depends(TenuoGuard("search"))
        ):
            print(f"Authorized by: {ctx.warrant.issuer}")
            return {"query": query}

    Args:
        tool: Tool name to authorize
        extract_args: Optional custom arg extraction function. It may be a
            plain function or an ``async def`` (needed to read a JSON body via
            ``await request.json()``). It receives the request after the
            framework has parsed it, so a repeated JSON key is not visible.
            When the handler still has the raw body, parse it with
            :func:`tenuo.parse_strict_json` first.
    """

    def __new__(cls, *args: Any, **kwargs: Any) -> "TenuoGuard":
        # FastAPI decides sync vs async from the type's ``__call__``, so an
        # async extractor gets a subclass whose ``__call__`` is a coroutine.
        # Guards with sync (or no) extractors keep the sync ``__call__``.
        if cls is TenuoGuard and _is_async_callable(kwargs.get("extract_args")):
            cls = _AsyncTenuoGuard
        return super().__new__(cls)

    def __init__(
        self,
        tool: str,
        *,
        extract_args: Optional[Callable[[Request], Union[Dict[str, Any], Awaitable[Dict[str, Any]]]]] = None,
        approval_handler: Optional[Any] = None,
    ) -> None:
        self.tool = tool
        self.extract_args = extract_args
        self._approval_handler = approval_handler

        from .control_plane import get_or_create
        self._control_plane = get_or_create()

    def _enforce_with_pop_signature(
        self,
        warrant: Warrant,
        tool: str,
        args: Dict[str, Any],
        pop_signature: bytes,
        parents: Optional[List] = None,
        approvals: Optional[List] = None,
        replay_admissions: Optional[Any] = None,
        defaults: Optional[Dict[str, Any]] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> EnforcementResult:
        """
        Adapter for FastAPI's client-side PoP pattern.

        Uses the shared inbound PEP (``verify_inbound_call``) so FastAPI,
        MCP, A2A, and Temporal apply the same chain and receipt rules.

        When ``parents`` is provided (warrants extracted from a WarrantStack),
        the parent chain is passed through to the shared verifier.
        """
        from tenuo_core import Authorizer as _Authorizer

        from tenuo._enforcement import verify_inbound_call
        from tenuo.runtime import bind_runtime, get_runtime

        if config is None:
            config = _config
        runtime = config.get("runtime") or get_runtime()

        # Resolve trusted issuer keys:
        #   1. FastAPI-local configure_tenuo(..., trusted_issuers=[...])
        #   2. Runtime.authorizer() when a Runtime is bound
        #   3. tenuo.configure(trusted_roots=[...])
        # If none are set, fail-closed.
        trusted_issuers = config.get("trusted_issuers") or []
        if trusted_issuers:
            authorizer = _Authorizer(trusted_roots=list(trusted_issuers))
        elif runtime is not None:
            authorizer = runtime.authorizer()
        else:
            from tenuo.config import resolve_trusted_roots as _resolve_roots
            _global_roots = _resolve_roots(None)
            if _global_roots:
                authorizer = _Authorizer(trusted_roots=list(_global_roots))
            else:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "configuration_error",
                        "message": (
                            "No trusted_issuers configured. "
                            "Call configure_tenuo(app, trusted_issuers=[issuer_key.public_key]) at startup."
                        ),
                    },
                )

        with bind_runtime(runtime):
            result = verify_inbound_call(
                tool_name=tool,
                tool_args=args,
                warrant=warrant,
                pop_signature=pop_signature,
                authorizer=authorizer,
                warrant_chain=parents or [],
                approval_handler=self._approval_handler,
                approvals=approvals,
                check_replay=True,
                replay_admissions=replay_admissions,
                defaults=defaults,
            )
            from tenuo.receipts import collect_enforcement_receipt
            collect_enforcement_receipt(
                result, getattr(result, "chain_result", None), runtime=runtime
            )
            return result

    def __call__(
        self,
        request: Request,
        warrant: Optional[Warrant] = Depends(get_warrant_header),
        x_tenuo_pop: Optional[str] = Header(None, alias=X_TENUO_POP),
        x_tenuo_approvals: Optional[str] = Header(None, alias=X_TENUO_APPROVALS),
    ) -> SecurityContext:
        """
        Verify authorization and return SecurityContext.
        """
        warrant, x_tenuo_pop = self._check_credentials(warrant, x_tenuo_pop)

        # 3. Extract Args
        if self.extract_args:
            auth_args = self.extract_args(request)
            if inspect.isawaitable(auth_args):
                # An awaitable reached the sync path (e.g. a sync wrapper that
                # returns a coroutine). Fail closed rather than authorize junk.
                if inspect.iscoroutine(auth_args):
                    auth_args.close()
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail={
                        "error": "configuration_error",
                        "message": "extract_args returned an awaitable; define it with async def",
                    },
                )
        else:
            # Default: path params + query params, typed from the endpoint signature
            auth_args = _default_extract_args(request)

        return self._authorize(request, warrant, x_tenuo_pop, x_tenuo_approvals, auth_args)

    def _check_credentials(self, warrant: Optional[Warrant], x_tenuo_pop: Optional[str]) -> Tuple[Warrant, str]:
        """Steps 1-2: reject missing headers or an expired warrant before extracting args."""
        # 1. Check Headers - 401 for missing auth
        if not warrant:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "missing_warrant",
                    "message": "Missing X-Tenuo-Warrant header",
                },
                headers={"WWW-Authenticate": "Tenuo"},
            )
        if not x_tenuo_pop:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "missing_pop",
                    "message": "Missing X-Tenuo-PoP header",
                },
                headers={"WWW-Authenticate": "Tenuo"},
            )

        # 2. Check expiry first (distinct error)
        if warrant.is_expired():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "error": "warrant_expired",
                    "message": "Warrant has expired",
                    "suggestion": "Request a fresh warrant from the issuer",
                },
                headers={"WWW-Authenticate": "Tenuo"},
            )
        return warrant, x_tenuo_pop

    def _authorize(
        self,
        request: Request,
        warrant: Warrant,
        x_tenuo_pop: str,
        x_tenuo_approvals: Optional[str],
        auth_args: Dict[str, Any],
    ) -> SecurityContext:
        """Steps 4-5: decode PoP/approvals, enforce, and map the result to HTTP."""
        app_state = getattr(request.scope.get("app"), "state", None)
        config = getattr(app_state, "tenuo_config", _config)

        # 4. Decode PoP Signature
        try:
            pop_sig_bytes = base64.b64decode(x_tenuo_pop)
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": "invalid_pop",
                    "message": "Invalid base64 encoding in X-Tenuo-PoP",
                },
            )

        # 4b. Decode approvals header (JSON array of base64 CBOR-encoded SignedApprovals)
        decoded_approvals: Optional[List] = None
        if x_tenuo_approvals:
            try:
                import json

                from tenuo_core import SignedApproval  # type: ignore[attr-defined]

                raw_list = json.loads(base64.b64decode(x_tenuo_approvals))
                decoded_approvals = [SignedApproval.from_bytes(base64.b64decode(item)) for item in raw_list]
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={
                        "error": "invalid_approval",
                        "message": f"Invalid X-Tenuo-Approvals header: {exc}",
                    },
                ) from exc

        # 5. Authorize using Adapter (include delegation chain parents if present)
        parents = getattr(request.state, "tenuo_parents", [])
        from tenuo.nonce import _RequestNonceAdmissions

        replay_admissions = request.scope.setdefault("tenuo.nonce_admissions", _RequestNonceAdmissions())
        try:
            enforcement = self._enforce_with_pop_signature(
                warrant=warrant,
                tool=self.tool,
                args=auth_args,
                pop_signature=pop_sig_bytes,
                parents=parents,
                approvals=decoded_approvals,
                replay_admissions=replay_admissions,
                defaults=_handler_defaults(request, auth_args),
                config=config,
            )
        except ApprovalRequired as approval_required:
            req = approval_required.request
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error": "approval_required",
                    "message": req.message or str(approval_required),
                    "tool": req.tool,
                    "request_hash": req.request_hash.hex(),
                    "min_approvals": req.min_approvals or 1,
                },
            )
        except ApprovalGateTriggered as gate:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error": "approval_required",
                    "message": gate.message,
                    "tool": gate.tool,
                    "request_id": gate.request_id,
                    "request_hash": gate.request_hash,
                    "min_approvals": gate.min_approvals,
                },
            )
        except InsufficientApprovals as insuf:
            # Multi-sig threshold not met — distinct from a scope denial.
            # 409 Conflict mirrors the ApprovalGateTriggered shape so callers
            # can use the same retry-with-approval branch for both flows.
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "error": "insufficient_approvals",
                    "message": str(insuf),
                    "got": insuf.details.get("received", 0) if hasattr(insuf, "details") else 0,
                    "need": insuf.details.get("required", 0) if hasattr(insuf, "details") else 0,
                },
            )

        if self._control_plane is not None:
            try:
                self._control_plane.emit_for_enforcement(enforcement, chain_result=enforcement.chain_result)
            except Exception:
                logger.warning("Control plane emission failed for '%s'; audit event lost", self.tool, exc_info=True)

        if not enforcement.allowed:
            # Generate a request ID for log correlation
            request_id = str(uuid.uuid4())[:8]
            reason = enforcement.denial_reason or "Authorization denied"

            # Log detailed info for operators (never exposed to clients).
            # Argument names and a stable error type only: request values and
            # free-form denial reasons stay out of logs.
            logger.warning(
                "[%s] Authorization denied for tool '%s' with arg keys %s. Error type: %s. Warrant ID: %s",
                request_id,
                self.tool,
                sorted(auth_args),
                enforcement.error_type or "authorization_denied",
                warrant.id,
            )

            # Check if detailed errors are allowed (dev mode only)
            expose_details = config.get("expose_error_details", False)

            # Map specific errors to HTTP codes
            if enforcement.error_type == "insufficient_approvals":
                meta = enforcement.approval_metadata or {}
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={
                        "error": "insufficient_approvals",
                        "message": reason,
                        "got": meta.get("got", 0),
                        "need": meta.get("need", 0),
                        "request_id": request_id,
                    },
                )

            if enforcement.error_type == "approval_required":
                meta = enforcement.approval_metadata or {}
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail={
                        "error": "approval_required",
                        "message": reason,
                        "tool": self.tool,
                        "request_hash": meta.get("request_hash", ""),
                        "min_approvals": meta.get("min_approvals", 1),
                        "request_id": request_id,
                    },
                )

            if enforcement.error_type == "expired" or (
                "expired" in reason.lower() and "proof-of-possession" not in reason.lower()
            ):
                 raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail={
                        "error": "warrant_expired",
                        "message": "Warrant has expired",
                        "suggestion": "Request a fresh warrant from the issuer",
                    },
                    headers={"WWW-Authenticate": "Tenuo"},
                )

            # Standard 403 Forbidden
            if expose_details:
                detail = {
                    "error": "authorization_denied",
                    "message": f"Authorization denied: {reason}",
                    "tool": self.tool,
                    "args": auth_args,
                    "request_id": request_id,
                }
            else:
                detail = {
                    "error": "authorization_denied",
                    "message": "Authorization denied",
                    "request_id": request_id,
                }

            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=detail,
            )

        return SecurityContext(
            warrant=warrant,
            args=auth_args,
            tool=self.tool,
            idempotency_key=enforcement.idempotency_key,
        )


_JSON_SCALARS = (bool, int, float, str)


def _is_list_annotation(annotation: Any) -> bool:
    """True for ``list[X]`` / ``List[X]``, optionally wrapped in ``Optional``."""
    origin = typing.get_origin(annotation)
    if origin is Union or origin is getattr(types, "UnionType", None):
        args = [a for a in typing.get_args(annotation) if a is not type(None)]
        return len(args) == 1 and _is_list_annotation(args[0])
    return annotation is list or origin is list


def _coerce(field: Any, raw: Any) -> Any:
    """Validate ``raw`` with FastAPI's own Pydantic field adapter.

    Returns ``raw`` unchanged when validation fails (the request is then
    authorized against the untyped string, which fails closed on numeric
    constraints, and FastAPI rejects it with 422 after the guard), or when
    the result is not a plain JSON value that a client can sign.

    ``ModelField.validate`` is the compatibility boundary FastAPI itself
    maintains across Pydantic 1 and 2. Reconstructing a ``TypeAdapter`` from
    the annotation both loses ``Query``/``Path`` constraints and crashes on
    FastAPI 0.100 installations that still use Pydantic 1.
    """
    try:
        value, errors = field.validate(raw, {}, loc=(field.field_info.in_.value, field.alias))
    except Exception:
        return raw
    if errors:
        return raw
    if type(value) in _JSON_SCALARS:
        return value
    if type(value) is list and all(type(v) in _JSON_SCALARS for v in value):
        return value
    return raw


def _declared_params(dependant: Any, kind: str) -> List[Any]:
    """Params of ``kind`` declared by the endpoint or any of its dependencies."""
    found: List[Any] = []
    seen: set = set()
    stack = [dependant]
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        found.extend(getattr(node, kind, None) or [])
        stack.extend(getattr(node, "dependencies", None) or [])
    return found


def _same_argument_view(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(_same_argument_view(a, b) for a, b in zip(left, right))
    return left == right


def _default_extract_args(request: Request) -> Dict[str, Any]:
    """Path + query params, typed from the endpoint and its dependencies.

    The guard should authorize exactly what the handler receives, and PoP
    signs typed values, so ``?limit=5`` for ``limit: int`` is checked as
    ``5``, not ``"5"``. Params the endpoint does not declare stay strings.

    A path param keeps its value when the query string repeats its name,
    since the handler receives the path value. A list-typed query param is
    checked with every value, wherever in the dependency tree it is declared.
    """
    args: Dict[str, Any] = {**dict(request.query_params), **request.path_params}
    dependant = getattr(request.scope.get("route"), "dependant", None)
    if dependant is None:
        return args

    declared: Dict[str, Any] = {}

    def record(key: str, value: Any) -> None:
        if key in declared and not _same_argument_view(declared[key], value):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Ambiguous argument {key!r} has different handler/dependency values; "
                "configure a custom args_extractor that names each value explicitly.",
            )
        declared[key] = value
        args[key] = value

    for field in _declared_params(dependant, "path_params"):
        key = field.alias
        if key in request.path_params:
            record(key, _coerce(field, request.path_params[key]))

    for field in _declared_params(dependant, "query_params"):
        key = field.alias
        if key not in request.query_params:
            continue
        if key in request.path_params and key not in declared:
            record(key, request.path_params[key])
        annotation = getattr(field.field_info, "annotation", None) or getattr(field, "outer_type_", None)
        if _is_list_annotation(annotation):
            record(key, _coerce(field, request.query_params.getlist(key)))
        else:
            record(key, _coerce(field, request.query_params[key]))
    return args


def _handler_defaults(request: Request, sent: Dict[str, Any]) -> Dict[str, Any]:
    """Defaults FastAPI passes the handler for query parameters the request leaves out.

    A warrant that marks one optional checks its default as if it had been sent.
    """
    from ._defaults import COMPUTED, readable_default

    dependant = getattr(request.scope.get("route"), "dependant", None)
    found: Dict[str, Any] = {}
    for field in _declared_params(dependant, "query_params"):
        key = field.alias
        # Only a value in the query string stops FastAPI from using the
        # default. The same name from the path or from an extractor is another
        # value, and the shared check refuses the two under one name.
        if key in request.query_params:
            continue
        if getattr(field, "required", False):
            continue
        if getattr(getattr(field, "field_info", None), "default_factory", None) is not None:
            value: Any = COMPUTED
        else:
            try:
                value = readable_default(field.get_default())
            except Exception:
                value = COMPUTED
        # The endpoint and a dependency can declare the same name with different
        # defaults; each receives its own, so no single value can be checked.
        if key in found and not (found[key] is not COMPUTED and _same_argument_view(found[key], value)):
            value = COMPUTED
        found[key] = value
    return found


def _is_async_callable(fn: Any) -> bool:
    if fn is None:
        return False
    return inspect.iscoroutinefunction(fn) or inspect.iscoroutinefunction(getattr(fn, "__call__", None))


class _AsyncTenuoGuard(TenuoGuard):
    """TenuoGuard variant used when ``extract_args`` is async (see ``TenuoGuard.__new__``)."""

    async def __call__(  # type: ignore[override]
        self,
        request: Request,
        warrant: Optional[Warrant] = Depends(get_warrant_header),
        x_tenuo_pop: Optional[str] = Header(None, alias=X_TENUO_POP),
        x_tenuo_approvals: Optional[str] = Header(None, alias=X_TENUO_APPROVALS),
    ) -> SecurityContext:
        warrant, x_tenuo_pop = self._check_credentials(warrant, x_tenuo_pop)
        assert self.extract_args is not None
        result = self.extract_args(request)
        auth_args = await result if inspect.isawaitable(result) else result
        return self._authorize(request, warrant, x_tenuo_pop, x_tenuo_approvals, auth_args)


# Backwards compatibility alias
TenuoSecurity = TenuoGuard


# =============================================================================
# Async body extraction helper
# =============================================================================


async def extract_body_args(request: Request) -> Dict[str, Any]:
    """
    Helper to extract args from JSON body.

    Use with TenuoGuard's extract_args parameter for body-based authorization.
    Note: Must be called within an async context.

    Usage:
        async def custom_extract(request: Request) -> Dict[str, Any]:
            body = await extract_body_args(request)
            return {**dict(request.query_params), **body}

        @app.post("/action")
        async def action(ctx: SecurityContext = Depends(TenuoGuard("action", extract_args=custom_extract))):
            ...
    """
    try:
        return await request.json()
    except Exception:
        return {}


# =============================================================================
# SecureAPIRouter: Drop-in replacement for APIRouter
# =============================================================================


_METHOD_SUFFIX = {"GET": "read", "POST": "create", "PUT": "update", "DELETE": "delete", "PATCH": "update"}


def _calls_tenuo_guard(path: str, call: Any) -> bool:
    """True if ``call`` is a TenuoGuard or depends on one anywhere in its tree."""
    if isinstance(call, TenuoGuard):
        return True
    if not callable(call):
        return False
    try:
        from fastapi.dependencies.utils import get_dependant

        return _has_tenuo_guard(get_dependant(path=path, call=call))
    except Exception:
        # Unknown shape: report unguarded so the caller adds a guard.
        return False


def _lazy_include_supported() -> bool:
    """Detect lazy inclusion by capability rather than a version cutoff."""
    try:
        from fastapi.routing import iter_route_contexts  # type: ignore[attr-defined]  # noqa: F401
    except ImportError:
        return False
    return True


class _IncludedRoutesGuard(TenuoGuard):
    """Guards the routes of a router included into a ``SecureAPIRouter``.

    Lazy FastAPI includes keep routers by reference, so their routes never pass
    through ``SecureAPIRouter.add_api_route``. This guard is attached as an
    include-level dependency and authorizes each request under the tool name
    the route would get if it were declared on the ``SecureAPIRouter``
    (include prefix + route path). Routes that already carry a ``TenuoGuard``
    are left to it. A route the guard cannot name is denied.
    """

    def __init__(self, owner: "SecureAPIRouter", router: Any, prefix: str, dependencies: Iterable[Any]) -> None:
        super().__init__("")
        self._owner = owner
        self._included = router
        self._prefix = prefix
        self._dependencies = list(dependencies)
        # id(route) -> (route, tool); tool is None when the route guards itself.
        self._tools: Dict[int, Tuple[Any, Optional[str]]] = {}
        self._guards: Dict[str, TenuoGuard] = {}
        self._lock = threading.Lock()

    def refresh(self) -> None:
        """Name every route the included router serves (it may have changed since)."""
        from fastapi.routing import APIRoute, iter_route_contexts  # type: ignore[attr-defined]

        tools: Dict[int, Tuple[Any, Optional[str]]] = {}
        for context in iter_route_contexts(self._included.routes):
            route = context.original_route
            if not isinstance(route, APIRoute):
                raise ConfigurationError(
                    "SecureAPIRouter cannot guard websocket, mount, frontend or plain "
                    f"Starlette routes ({getattr(context, 'path', route)!r}); "
                    "serve them from a separate router"
                )
            path = self._prefix + (context.path or "")
            tool = None
            if not (
                _has_tenuo_guard(context.dependant)
                or self._owner._is_guarded(path, route.endpoint, self._dependencies)
            ):
                tool = self._owner._infer_tool(path, context.methods or ["GET"])
            previous = tools.get(id(route))
            if previous is not None and previous[1] != tool:
                raise ConfigurationError(
                    "SecureAPIRouter cannot infer distinct authority for aliases of the same "
                    "route object; add an explicit TenuoGuard to each inclusion or use separate routes"
                )
            tools[id(route)] = (route, tool)
        self._tools = tools

    def __call__(  # type: ignore[override]
        self,
        request: Request,
        warrant: Optional[Warrant] = Depends(get_warrant_header),
        x_tenuo_pop: Optional[str] = Header(None, alias=X_TENUO_POP),
        x_tenuo_approvals: Optional[str] = Header(None, alias=X_TENUO_APPROVALS),
    ) -> Optional[SecurityContext]:
        route = request.scope.get("route")
        entry = self._tools.get(id(route))
        if entry is None or entry[0] is not route:
            # Route added to the included router after include_router().
            try:
                with self._lock:
                    self.refresh()
            except ConfigurationError:
                logger.error("SecureAPIRouter could not name an included route", exc_info=True)
                entry = None
            else:
                entry = self._tools.get(id(route))
        if entry is None or entry[0] is not route:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": "authorization_denied", "message": "Authorization denied"},
            )
        tool = entry[1]
        if tool is None:
            return None  # The route's own TenuoGuard authorizes it.
        guard = self._guards.get(tool)
        if guard is None:
            guard = self._guards.setdefault(tool, TenuoGuard(tool, approval_handler=self._approval_handler))
        return guard(request, warrant, x_tenuo_pop, x_tenuo_approvals)


class SecureAPIRouter(APIRouter):  # type: ignore[misc,valid-type]
    """
    Drop-in replacement for FastAPI APIRouter with automatic Tenuo protection.

    Every HTTP route this router serves is protected by Tenuo: routes added
    with the decorators, with ``add_api_route()``, and the routes of routers
    passed to ``include_router()``. The tool name is inferred from the route
    path and method unless ``tool=`` is given.

    Usage:
        router = SecureAPIRouter()

        @router.get("/users/{user_id}")  # Auto-protected as "users_user_id_read"
        def get_user(user_id: str): ...

        app.include_router(router)

    A route that already depends on a ``TenuoGuard`` keeps that guard and gets
    no second one, except through the decorators, which always add theirs.
    Websocket routes, mounts, frontends and plain Starlette routes cannot carry
    a ``TenuoGuard``, so adding one raises ``ConfigurationError``. Two routes
    whose inferred tool names collide (``/admin_users`` and ``/admin/users``)
    also raise; pass ``tool=`` for one of them.

    This is a real ``APIRouter`` subclass, so ``app.include_router(router)``
    and nested ``router.include_router(...)`` work on every supported FastAPI
    version. (Newer FastAPI versions include routers lazily by reference, which a
    delegating wrapper cannot satisfy: its routes were silently dropped.)
    """

    def __init__(self, *args: Any, tool_prefix: Optional[str] = None, require_pop: bool = True, **kwargs: Any) -> None:
        if not FASTAPI_AVAILABLE:
            raise ImportError("FastAPI is required for SecureAPIRouter")

        super().__init__(*args, **kwargs)
        self.tool_prefix = tool_prefix
        self.require_pop = require_pop
        # Inferred tool name -> route path it was inferred from.
        self._inferred_tools: Dict[str, str] = {}
        self._inferred_lock = threading.Lock()
        self._included_guards: List[_IncludedRoutesGuard] = []
        self._validated_routes_version: Optional[int] = None
        if self.routes:
            raise ConfigurationError(
                "SecureAPIRouter(routes=...) would serve those routes unguarded; "
                "add them with the router's decorators or add_api_route()"
            )

    @property
    def _router(self) -> "SecureAPIRouter":
        """Backwards compatibility: this used to be a wrapper around ``_router``."""
        return self

    async def _validate_dispatch(self, scope: Any, receive: Any, send: Any) -> bool:
        """Reject late unsafe additions before FastAPI can dispatch their bodies.

        Include-level dependencies do not run for plain Starlette routes or
        mounts. Validate the include graph at the router boundary as well,
        including aliases that reuse a previously cached route object.
        """
        if scope["type"] not in ("http", "websocket"):
            return True
        # Use FastAPI's own graph invalidation when available. Older lazy
        # implementations without this hook are revalidated on every call.
        version_fn = getattr(self, "_get_routes_version", None)
        version = version_fn() if callable(version_fn) else None
        if version is not None and version == self._validated_routes_version:
            return True
        try:
            for guard in self._included_guards:
                with guard._lock:
                    guard.refresh()
        except ConfigurationError:
            logger.error("SecureAPIRouter refused an unsafe included route graph", exc_info=True)
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            else:
                response = JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"detail": {"error": "authorization_denied", "message": "Authorization denied"}},
                )
                await response(scope, receive, send)
            return False
        self._validated_routes_version = version
        return True

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if await self._validate_dispatch(scope, receive, send):
            await super().__call__(scope, receive, send)

    async def handle(self, scope: Any, receive: Any, send: Any) -> None:
        # Lazy FastAPI includes dispatch through handle(), not __call__().
        if await self._validate_dispatch(scope, receive, send):
            # Eager-inclusion versions have no handle() hook.
            handler = getattr(super(), "handle", super().__call__)
            await handler(scope, receive, send)

    def _get_tool_name(self, path: str, method: str, name: Optional[str] = None) -> str:
        """Infer tool name from route info."""
        if name:
            return name
        # Determine tool name from path: /users/{id} -> users_read
        # Clean path: remove {params} and slashes
        clean_path = path.strip("/").replace("{", "").replace("}", "").replace("/", "_")
        if not clean_path:
            clean_path = "root"

        # Add prefix
        prefix = f"{self.tool_prefix}_" if self.tool_prefix else ""

        # Method suffix
        suffix = _METHOD_SUFFIX.get(method.upper(), method.lower())

        return f"{prefix}{clean_path}_{suffix}"

    def _infer_tool(self, path: str, methods: Iterable[str], name: Optional[str] = None) -> str:
        """Infer one tool name for a route and reject names another path already uses."""
        if name:
            return name
        requested = {m.upper() for m in methods} or {"GET"}
        # Only the standard GET/HEAD pair shares inferred read authority.
        considered = {"GET"} if "GET" in requested and requested <= {"GET", "HEAD"} else requested
        names = {self._get_tool_name(path, method) for method in considered}
        if len(names) != 1:
            raise ConfigurationError(
                f"SecureAPIRouter cannot infer one tool name for {path!r} with methods "
                f"{sorted(considered)}: pass tool= explicitly"
            )
        tool = names.pop()
        with self._inferred_lock:
            other = self._inferred_tools.setdefault(tool, path)
        if other != path:
            raise ConfigurationError(
                f"SecureAPIRouter inferred the tool name {tool!r} for both {other!r} and "
                f"{path!r}; pass tool= explicitly for one of them"
            )
        return tool

    def _is_guarded(self, path: str, endpoint: Callable, dependencies: Iterable[Any]) -> bool:
        calls: List[Any] = [endpoint]
        calls.extend(getattr(dep, "dependency", None) for dep in (*self.dependencies, *dependencies))
        return any(_calls_tenuo_guard(path, call) for call in calls)

    def add_api_route(  # type: ignore[override]
        self,
        path: str,
        endpoint: Callable[..., Any],
        *args: Any,
        tool: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        """Add a route, adding a ``TenuoGuard`` unless one already protects it."""
        dependencies = list(kwargs.pop("dependencies", None) or [])
        if tool is not None or not self._is_guarded(path, endpoint, dependencies):
            actual_tool = tool or self._infer_tool(path, kwargs.get("methods") or ["GET"])
            dependencies.append(Depends(TenuoGuard(actual_tool)))
        super().add_api_route(path, endpoint, *args, dependencies=dependencies, **kwargs)

    def include_router(self, router: Any, *args: Any, prefix: str = "", **kwargs: Any) -> None:  # type: ignore[override]
        """Include ``router`` with every one of its HTTP routes guarded.

        Eager inclusion copies routes through ``add_api_route``. With lazy
        inclusion they stay on ``router``, so an include-level guard names
        and authorizes each one, including routes added to ``router`` later.
        """
        guard: Optional[_IncludedRoutesGuard] = None
        if _lazy_include_supported():
            guard = _IncludedRoutesGuard(self, router, prefix, kwargs.get("dependencies") or [])
            guard.refresh()
            kwargs["dependencies"] = [*(kwargs.get("dependencies") or []), Depends(guard)]
        super().include_router(router, *args, prefix=prefix, **kwargs)
        if guard is not None:
            self._included_guards.append(guard)

    def _refuse(self, kind: str, path: Any) -> None:
        raise ConfigurationError(
            f"SecureAPIRouter cannot guard {kind} ({path!r}); serve it from a separate router"
        )

    def add_route(self, path: str, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        self._refuse("plain Starlette routes", path)

    def add_websocket_route(self, path: str, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        self._refuse("websocket routes", path)

    def add_api_websocket_route(self, path: str, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        self._refuse("websocket routes", path)

    def mount(self, path: str, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        self._refuse("mounts", path)

    def host(self, host: str, *args: Any, **kwargs: Any) -> None:  # type: ignore[override]
        self._refuse("host routes", host)

    def frontend(self, path: str, *args: Any, **kwargs: Any) -> Any:  # type: ignore[override]
        self._refuse("frontends", path)

    def get(self, path: str, tool: Optional[str] = None, **kwargs: Any) -> Callable:  # type: ignore[override]
        kwargs.pop("methods", None)  # Remove if present to avoid duplicate
        return self.api_route(path, methods=["GET"], tool=tool, **kwargs)

    def post(self, path: str, tool: Optional[str] = None, **kwargs: Any) -> Callable:  # type: ignore[override]
        kwargs.pop("methods", None)
        return self.api_route(path, methods=["POST"], tool=tool, **kwargs)

    def put(self, path: str, tool: Optional[str] = None, **kwargs: Any) -> Callable:  # type: ignore[override]
        kwargs.pop("methods", None)
        return self.api_route(path, methods=["PUT"], tool=tool, **kwargs)

    def delete(self, path: str, tool: Optional[str] = None, **kwargs: Any) -> Callable:  # type: ignore[override]
        kwargs.pop("methods", None)
        return self.api_route(path, methods=["DELETE"], tool=tool, **kwargs)

    def patch(self, path: str, tool: Optional[str] = None, **kwargs: Any) -> Callable:  # type: ignore[override]
        kwargs.pop("methods", None)
        return self.api_route(path, methods=["PATCH"], tool=tool, **kwargs)

    def api_route(  # type: ignore[override]
        self,
        path: str,
        methods: Optional[List[str]] = None,
        *args: Any,
        tool: Optional[str] = None,
        dependencies: Optional[List[Any]] = None,
        **kwargs: Any,
    ) -> Callable:
        """Add a route with auto-protection."""
        methods = list(methods) if methods else ["GET"]

        def decorator(func: Callable) -> Callable:
            # Determine tool name
            actual_tool = tool or self._infer_tool(path, methods, kwargs.get("name"))

            # The guard runs as a dependency, before the handler. The handler
            # does not have to accept the SecurityContext for it to execute.
            final_deps = list(dependencies) if dependencies else []
            final_deps.append(Depends(TenuoGuard(actual_tool)))

            return super(SecureAPIRouter, self).api_route(
                path, *args, methods=methods, dependencies=final_deps, **kwargs
            )(func)

        return decorator


__all__ = [
    # Configuration
    "configure_tenuo",
    "get_tenuo_config",
    # Dependencies
    "get_warrant_header",
    "require_warrant",
    "TenuoGuard",
    "TenuoSecurity",  # Backwards compat
    # Types
    "SecurityContext",
    # Helpers
    "extract_body_args",
    # Components
    "SecureAPIRouter",
    # Constants
    "X_TENUO_WARRANT",
    "X_TENUO_POP",
    "X_TENUO_APPROVALS",
    "FASTAPI_AVAILABLE",
]
