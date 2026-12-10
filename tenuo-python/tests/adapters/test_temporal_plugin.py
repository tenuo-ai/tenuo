"""Unit tests for ``TenuoTemporalPlugin`` (temporalio SimplePlugin integration)."""

import dataclasses
import inspect
from unittest.mock import MagicMock

import pytest

pytest.importorskip("temporalio")

from temporalio.plugin import SimplePlugin  # noqa: E402
from temporalio.worker.workflow_sandbox import (  # noqa: E402
    SandboxedWorkflowRunner,
    SandboxRestrictions,
)

from tenuo import SigningKey  # noqa: E402
from tenuo.temporal._client import TenuoClientInterceptor  # noqa: E402
from tenuo.temporal._config import TenuoPluginConfig  # noqa: E402
from tenuo.temporal._interceptors import TenuoWorkerInterceptor  # noqa: E402
from tenuo.temporal._resolvers import EnvKeyResolver  # noqa: E402
from tenuo.temporal_plugin import (  # noqa: E402
    TENUO_TEMPORAL_SIMPLE_PLUGIN_NAME,
    TenuoTemporalPlugin,
    _simple_plugin_kwargs,
    _ensure_tenuo_workflow_runner,
)


def _minimal_config() -> TenuoPluginConfig:
    sk = SigningKey.generate()
    return TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
    )


def test_plugin_name_matches_expected_id() -> None:
    p = TenuoTemporalPlugin(_minimal_config())
    assert p.name() == TENUO_TEMPORAL_SIMPLE_PLUGIN_NAME == "tenuo.TenuoTemporalPlugin"


def test_client_interceptor_exposed_and_shared() -> None:
    ci = TenuoClientInterceptor()
    p = TenuoTemporalPlugin(_minimal_config(), client_interceptor=ci)
    assert p.client_interceptor is ci
    p2 = TenuoTemporalPlugin(_minimal_config())
    assert isinstance(p2.client_interceptor, TenuoClientInterceptor)


def test_simple_plugin_kwargs_match_sdk_signature() -> None:
    """Every key we pass to ``SimplePlugin.__init__`` must exist on the installed SDK."""
    ci = TenuoClientInterceptor()
    wi = TenuoWorkerInterceptor(_minimal_config())
    kw = _simple_plugin_kwargs(ci, wi)
    params = inspect.signature(SimplePlugin.__init__).parameters
    for name in kw:
        assert name in params, f"SimplePlugin.__init__ has no {name!r} (got {sorted(kw)})"


def test_configure_worker_merges_interceptor_and_runner() -> None:
    ci = TenuoClientInterceptor()
    p = TenuoTemporalPlugin(_minimal_config(), client_interceptor=ci)
    # Unified ``interceptors=`` SimplePlugin reads the client's interceptor list when merging.
    mock_client = MagicMock()
    mock_client.config.return_value = {"interceptors": [ci]}
    cfg: dict = {"client": mock_client, "task_queue": "plugin-test-queue"}
    out = p.configure_worker(cfg)
    inters = out.get("interceptors") or []
    assert len(inters) == 1
    assert isinstance(inters[0], TenuoWorkerInterceptor)
    wr = out.get("workflow_runner")
    assert isinstance(wr, SandboxedWorkflowRunner)


def test_configure_worker_rejects_missing_task_queue() -> None:
    """Missing queue configuration must fail during Worker setup."""
    from tenuo.exceptions import ConfigurationError

    p = TenuoTemporalPlugin(_minimal_config())
    mock_client = MagicMock()
    mock_client.config.return_value = {"interceptors": [p.client_interceptor]}

    with pytest.raises(ConfigurationError, match="requires a non-empty task_queue"):
        p.configure_worker({"client": mock_client})


def test_configure_client_merges_client_interceptors() -> None:
    p = TenuoTemporalPlugin(_minimal_config())
    out = p.configure_client({})
    assert len(out.get("interceptors") or []) == 1


def test_ensure_tenuo_workflow_runner_none() -> None:
    wr = _ensure_tenuo_workflow_runner(None)
    assert isinstance(wr, SandboxedWorkflowRunner)


def test_ensure_tenuo_workflow_runner_preserves_custom_restrictions() -> None:
    base = SandboxedWorkflowRunner(
        restrictions=SandboxRestrictions.default.with_passthrough_modules("foo")
    )
    wr = _ensure_tenuo_workflow_runner(base)
    assert isinstance(wr, SandboxedWorkflowRunner)
    assert wr is not base


def test_ensure_tenuo_workflow_runner_non_sandbox_unchanged(caplog) -> None:
    class _NotSandboxed:
        """Stand-in for an unknown custom :class:`WorkflowRunner`."""

    existing = _NotSandboxed()
    with caplog.at_level("WARNING", logger="tenuo.temporal"):
        assert _ensure_tenuo_workflow_runner(existing) is existing
    assert any(
        "passthrough for" in rec.getMessage()
        for rec in caplog.records
    ), "Custom runners should log a passthrough warning."


def test_ensure_tenuo_workflow_runner_warns_on_unsandboxed(caplog) -> None:
    """UnsandboxedWorkflowRunner is allowed and warns."""
    import warnings
    try:
        from temporalio.worker.workflow_sandbox import UnsandboxedWorkflowRunner
    except ImportError:
        pytest.skip("UnsandboxedWorkflowRunner not available")

    existing = UnsandboxedWorkflowRunner()
    with caplog.at_level("WARNING", logger="tenuo.temporal"):
        with warnings.catch_warnings(record=True) as captured_warnings:
            warnings.simplefilter("always")
            result = _ensure_tenuo_workflow_runner(existing)

    assert result is existing, (
        "_ensure_tenuo_workflow_runner must not replace a user-supplied "
        "UnsandboxedWorkflowRunner — it should return it unchanged and warn."
    )

    user_warnings = [
        w for w in captured_warnings if issubclass(w.category, UserWarning)
    ]
    assert user_warnings, "UserWarning must be emitted for UnsandboxedWorkflowRunner."
    assert "UnsandboxedWorkflowRunner" in str(user_warnings[0].message)

    assert any(
        "UnsandboxedWorkflowRunner" in rec.getMessage()
        for rec in caplog.records
    ), "A tenuo.temporal logger warning must also be emitted."


def test_lazy_export_from_tenuo_temporal() -> None:
    import tenuo.temporal as tt

    cls = tt.TenuoTemporalPlugin
    assert cls is TenuoTemporalPlugin


def test_internal_mint_activity_registered():
    """_tenuo_internal_mint_activity is auto-registered by TenuoTemporalPlugin."""
    pytest.importorskip("temporalio")
    from tenuo.temporal._workflow import _tenuo_internal_mint_activity

    # The activity should be importable
    assert _tenuo_internal_mint_activity is not None
    # Its registered name should be "__tenuo_internal_mint"
    assert getattr(_tenuo_internal_mint_activity, "__temporal_activity_definition", None) is not None
    defn = _tenuo_internal_mint_activity.__temporal_activity_definition
    assert defn.name == "__tenuo_internal_mint"


# ---------------------------------------------------------------------------
# Item 1.2 — activity_fns auto-discovery
# ---------------------------------------------------------------------------

def test_activity_fns_auto_discovered() -> None:
    """TenuoTemporalPlugin auto-populates activity_fns from worker activities."""
    config = _minimal_config()
    assert not config.activity_fns

    plugin = TenuoTemporalPlugin(config)

    def mock_activity_a() -> None:
        pass

    def mock_activity_b() -> None:
        pass

    result = plugin.activities([mock_activity_a, mock_activity_b])  # type: ignore[operator]

    # The plugin works on a copy; the user's config must never be mutated.
    assert not config.activity_fns, (
        "TenuoTemporalPlugin must not mutate the user's config.activity_fns; "
        "auto-discovery should populate the plugin's private copy instead."
    )
    # Auto-discovery is visible on the plugin's private config copy.
    discovered = plugin._tenuo_config.activity_fns or []
    assert len(discovered) == 2  # noqa: PLR2004
    assert mock_activity_a in discovered
    assert mock_activity_b in discovered
    # The internal mint activity should also be appended to the return value
    assert len(result) >= 2  # noqa: PLR2004


def test_activity_fns_not_overwritten_if_already_set() -> None:
    """If activity_fns is already set, auto-discovery does not overwrite it."""

    def explicit_fn() -> None:
        pass

    config = _minimal_config()
    config.activity_fns = [explicit_fn]

    plugin = TenuoTemporalPlugin(config)

    def other_fn() -> None:
        pass

    plugin.activities([other_fn])  # type: ignore[operator]
    # User's config is untouched (we work on a copy).
    assert config.activity_fns == [explicit_fn]
    # Plugin's private copy also retains the explicit list (no overwrite).
    assert plugin._tenuo_config.activity_fns == [explicit_fn]


def test_config_is_not_mutated_between_plugin_instances() -> None:
    """Sharing a single TenuoPluginConfig between two plugins stays clean."""
    config = _minimal_config()
    assert not config.activity_fns

    plugin_a = TenuoTemporalPlugin(config)
    plugin_b = TenuoTemporalPlugin(config)

    def fn_a() -> None:
        pass

    def fn_b() -> None:
        pass

    plugin_a.activities([fn_a])  # type: ignore[operator]
    plugin_b.activities([fn_b])  # type: ignore[operator]

    # Each plugin auto-discovered its own activities, without contaminating
    # the other plugin or the user's shared config.
    assert not config.activity_fns
    assert fn_a in (plugin_a._tenuo_config.activity_fns or [])
    assert fn_b not in (plugin_a._tenuo_config.activity_fns or [])
    assert fn_b in (plugin_b._tenuo_config.activity_fns or [])
    assert fn_a not in (plugin_b._tenuo_config.activity_fns or [])


# ---------------------------------------------------------------------------
# Item 1.5 — Duplicate plugin hard error
# ---------------------------------------------------------------------------

def test_duplicate_plugin_registration_raises() -> None:
    """Calling configure_worker twice on the same instance raises ConfigurationError."""
    from tenuo.exceptions import ConfigurationError as TenuoConfigError

    plugin = TenuoTemporalPlugin(_minimal_config())

    # First call succeeds
    plugin.activities([])  # type: ignore[operator]

    # Second call on the same instance should raise with guidance pointing to
    # the client-inheritance pattern.
    with pytest.raises(
        TenuoConfigError,
        match=r"Duplicate Tenuo plugin registration.*Client\.connect",
    ):
        plugin.activities([])  # type: ignore[operator]


# ---------------------------------------------------------------------------
# Item 1.6 — preload_all() auto-called
# ---------------------------------------------------------------------------

def test_preload_all_auto_called() -> None:
    """TenuoTemporalPlugin.configure_worker auto-calls preload_all() if available."""
    preload_called: list[bool] = []

    class MockResolver:
        def resolve_sync(self, key_id: str) -> None:
            return None

        def preload_all(self) -> int:
            preload_called.append(True)
            return 0

    config = _minimal_config()
    config.key_resolver = MockResolver()  # type: ignore[assignment]

    plugin = TenuoTemporalPlugin(config)
    plugin.activities([])  # type: ignore[operator]

    assert preload_called, "preload_all() should have been called automatically"


def test_preload_all_not_called_if_unsupported() -> None:
    """If key_resolver has no preload_all(), configure_worker does not error."""
    class NoPreloadResolver:
        def resolve_sync(self, key_id: str) -> None:
            return None

    config = _minimal_config()
    config.key_resolver = NoPreloadResolver()  # type: ignore[assignment]

    plugin = TenuoTemporalPlugin(config)
    # Should not raise even though NoPreloadResolver has no preload_keys()
    plugin.activities([])  # type: ignore[operator]


def test_preload_failure_for_custom_resolver_logs_error(caplog) -> None:
    """Custom resolvers that fail preload log at ERROR, not WARNING."""

    class ExplodingResolver:
        def resolve_sync(self, key_id: str) -> None:
            return None

        def preload_all(self) -> int:
            raise RuntimeError("secrets store offline")

    config = _minimal_config()
    config.key_resolver = ExplodingResolver()  # type: ignore[assignment]
    plugin = TenuoTemporalPlugin(config)

    with caplog.at_level("ERROR", logger="tenuo.temporal"):
        plugin.activities([])  # type: ignore[operator]

    error_records = [r for r in caplog.records if r.levelname == "ERROR"]
    assert error_records, "Preload failure for a custom resolver must log ERROR."
    assert any(
        "ExplodingResolver" in r.getMessage() for r in error_records
    ), "Error message should name the failing resolver class."


def test_preload_failure_for_env_resolver_raises(monkeypatch) -> None:
    """EnvKeyResolver preload failure is fatal: resolve_sync can't fall back inside the sandbox."""
    from tenuo.exceptions import ConfigurationError

    config = _minimal_config()

    def _boom(self: EnvKeyResolver) -> int:
        raise RuntimeError("env scanned badly")

    monkeypatch.setattr(EnvKeyResolver, "preload_all", _boom)

    plugin = TenuoTemporalPlugin(config)
    with pytest.raises(ConfigurationError, match="EnvKeyResolver.preload_all"):
        plugin.activities([])  # type: ignore[operator]


def test_workflow_failure_exception_types_registered() -> None:
    """Tenuo domain exceptions are registered as workflow_failure_exception_types."""
    from tenuo.temporal.exceptions import (
        ChainValidationError,
        KeyResolutionError,
        LocalActivityError,
        PopVerificationError,
        TemporalConstraintViolation,
        TenuoContextError,
        WarrantExpired,
    )

    plugin = TenuoTemporalPlugin(_minimal_config())
    registered = list(getattr(plugin, "workflow_failure_exception_types", []) or [])
    # Tenuo must register at minimum the domain-level workflow failure types.
    expected = {
        TenuoContextError,
        PopVerificationError,
        TemporalConstraintViolation,
        WarrantExpired,
        ChainValidationError,
        KeyResolutionError,
        LocalActivityError,
    }
    missing = expected - set(registered)
    assert not missing, (
        f"TenuoTemporalPlugin should register these exceptions as workflow "
        f"failure types, but they are missing: {sorted(cls.__name__ for cls in missing)}."
    )


# ---------------------------------------------------------------------------
# Item 2.4 — Data-plane-only (read-only) workers
# ---------------------------------------------------------------------------

def test_none_key_resolver_allows_verification_only_worker() -> None:
    """Workers that only verify inbound calls do not need private key material."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(key_resolver=None, trusted_roots=[sk.public_key])

    assert config.key_resolver is None
    assert isinstance(TenuoWorkerInterceptor(config), TenuoWorkerInterceptor)


def test_omitted_signing_material_allows_verification_only_plugin() -> None:
    """The plugin can configure activity-only workers from trusted roots alone."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(trusted_roots=[sk.public_key])

    assert config.key_resolver is None
    assert isinstance(TenuoTemporalPlugin(config), TenuoTemporalPlugin)


def test_signing_key_synthesizes_resolver() -> None:
    """Passing signing_key= synthesizes a key_resolver automatically."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key])
    assert config.key_resolver is not None


def test_key_resolver_with_value_still_works() -> None:
    """Existing TenuoPluginConfig(key_resolver=EnvKeyResolver()) calls are unchanged."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
    )
    assert config.key_resolver is not None


# ---------------------------------------------------------------------------
# Item 2.1a — clearance_requirements config field
# ---------------------------------------------------------------------------


def test_clearance_requirements_none_by_default() -> None:
    """clearance_requirements defaults to None (no behavioral change when unset)."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key])
    assert config.clearance_requirements is None


def test_clearance_requirements_field_accepted() -> None:
    """clearance_requirements accepts a Dict[str, Clearance] without error."""
    Clearance = pytest.importorskip("tenuo_core", reason="tenuo_core not available").Clearance
    sk = SigningKey.generate()
    config = TenuoPluginConfig(
        signing_key=sk,
        trusted_roots=[sk.public_key],
        clearance_requirements={"send_email": Clearance.INTERNAL},
    )
    assert config.clearance_requirements is not None
    assert "send_email" in config.clearance_requirements


def test_clearance_requirements_multiple_tools() -> None:
    """clearance_requirements accepts multiple tool patterns including wildcard."""
    Clearance = pytest.importorskip("tenuo_core", reason="tenuo_core not available").Clearance
    sk = SigningKey.generate()
    config = TenuoPluginConfig(
        signing_key=sk,
        trusted_roots=[sk.public_key],
        clearance_requirements={
            "*": Clearance.EXTERNAL,
            "admin_*": Clearance.PRIVILEGED,
        },
    )
    assert len(config.clearance_requirements) == 2  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Item 2.1b — SRL (Signed Revocation List) support config fields
# ---------------------------------------------------------------------------


def test_revocation_list_none_by_default() -> None:
    """revocation_list defaults to None (no behavioral change when unset)."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key])
    assert config.revocation_list is None


def test_revocation_list_field_accepted() -> None:
    """revocation_list=None is accepted without error."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key], revocation_list=None)
    assert config.revocation_list is None


def test_revocation_list_provider_accepted() -> None:
    """revocation_list_provider and revocation_refresh_secs are accepted."""
    sk = SigningKey.generate()
    provider = lambda: None  # noqa: E731
    config = TenuoPluginConfig(
        signing_key=sk,
        trusted_roots=[sk.public_key],
        revocation_list_provider=provider,
        revocation_refresh_secs=60,
    )
    assert config.revocation_list_provider is provider
    assert config.revocation_refresh_secs == 60


def test_bounded_revocation_staleness_config_accepted() -> None:
    """Strict freshness is opt-in and requires a usable initial snapshot."""
    sk = SigningKey.generate()
    srl = object()
    config = TenuoPluginConfig(
        signing_key=sk,
        trusted_roots=[sk.public_key],
        revocation_list_provider=lambda: srl,
        revocation_refresh_secs=30,
        max_revocation_refresh_staleness_secs=90,
    )

    assert config._last_good_revocation_list is srl
    assert config.max_revocation_refresh_staleness_secs == 90


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        (
            {"max_revocation_refresh_staleness_secs": 0},
            "must be positive",
        ),
        (
            {"max_revocation_refresh_staleness_secs": 60},
            "requires revocation_list_provider",
        ),
        (
            {
                "revocation_list_provider": lambda: object(),
                "max_revocation_refresh_staleness_secs": 60,
            },
            "requires revocation_refresh_secs",
        ),
        (
            {
                "revocation_list_provider": lambda: object(),
                "revocation_refresh_secs": 60,
                "max_revocation_refresh_staleness_secs": 30,
            },
            "greater than or equal",
        ),
    ],
)
def test_bounded_revocation_staleness_rejects_invalid_config(kwargs, message) -> None:
    from tenuo.exceptions import ConfigurationError

    sk = SigningKey.generate()
    with pytest.raises(ConfigurationError, match=message):
        TenuoPluginConfig(
            signing_key=sk,
            trusted_roots=[sk.public_key],
            **kwargs,
        )


def test_bounded_revocation_staleness_requires_startup_snapshot() -> None:
    from tenuo.exceptions import ConfigurationError

    sk = SigningKey.generate()
    with pytest.raises(ConfigurationError, match="initial revocation snapshot"):
        TenuoPluginConfig(
            signing_key=sk,
            trusted_roots=[sk.public_key],
            revocation_list_provider=lambda: None,
            revocation_refresh_secs=30,
            max_revocation_refresh_staleness_secs=90,
        )


def test_config_private_provider_state_is_excluded_from_equality() -> None:
    """Provider caches and locks must not make identical configs compare unequal."""
    sk = SigningKey.generate()
    resolver = EnvKeyResolver()

    config_a = TenuoPluginConfig(
        key_resolver=resolver,
        trusted_roots=[sk.public_key],
    )
    config_b = TenuoPluginConfig(
        key_resolver=resolver,
        trusted_roots=[sk.public_key],
    )

    assert config_a == config_b


def test_plugin_copy_does_not_refetch_revocation_provider() -> None:
    """Worker plugin copies must inherit last-good SRL state, not re-fetch."""
    from tenuo.temporal_plugin import TenuoTemporalPlugin

    sk = SigningKey.generate()
    calls = 0

    def provider():
        nonlocal calls
        calls += 1
        return None

    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
        revocation_list_provider=provider,
    )
    assert calls == 1
    TenuoTemporalPlugin(config)
    assert calls == 1
    assert config._last_good_revocation_list is None


def test_plugin_copy_does_not_refetch_trusted_roots_provider() -> None:
    """Worker plugin copies must not re-call trusted_roots_provider."""
    from tenuo.temporal_plugin import TenuoTemporalPlugin

    sk = SigningKey.generate()
    calls = 0

    def provider():
        nonlocal calls
        calls += 1
        return [sk.public_key]

    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots_provider=provider,
    )
    assert calls == 1
    TenuoTemporalPlugin(config)
    assert calls == 1


def test_config_replace_preserves_provider_snapshots() -> None:
    """``dataclasses.replace`` must carry last-known-good provider state.

    Regression: readiness used to be an ``init=True`` flag while the snapshots
    themselves were ``init=False``, so any ``replace()`` produced a config that
    claimed to be primed while carrying no roots and no SRL to fall back on.
    """
    sk = SigningKey.generate()
    srl = object()
    calls = {"roots": 0, "srl": 0}

    def roots_provider():
        calls["roots"] += 1
        return [sk.public_key]

    def srl_provider():
        calls["srl"] += 1
        return srl

    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots_provider=roots_provider,
        revocation_list_provider=srl_provider,
    )
    assert calls == {"roots": 1, "srl": 1}

    copy = dataclasses.replace(config, dry_run=False)

    assert copy._provider_snapshots_ready
    assert copy._last_good_trusted_roots == [sk.public_key]
    assert copy._last_good_revocation_list is srl
    assert (
        copy._last_good_revocation_refresh_monotonic
        == config._last_good_revocation_refresh_monotonic
    )
    assert copy.trusted_roots == [sk.public_key]
    assert calls == {"roots": 1, "srl": 1}


def test_config_replace_cannot_enable_staleness_without_snapshot() -> None:
    """A carried ready snapshot with no SRL still fails strict validation."""
    from tenuo.exceptions import ConfigurationError

    sk = SigningKey.generate()
    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
        revocation_list_provider=lambda: None,
        revocation_refresh_secs=30,
    )

    with pytest.raises(ConfigurationError, match="initial revocation snapshot"):
        dataclasses.replace(
            config,
            max_revocation_refresh_staleness_secs=90,
        )


def test_config_replace_after_root_refresh_uses_latest_snapshot() -> None:
    """A copied provider config must not reactivate its startup trust roots."""
    startup = SigningKey.generate().public_key
    rotated = SigningKey.generate().public_key

    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots_provider=lambda: [startup],
    )
    config._record_provider_snapshot(trusted_roots=[rotated])

    copy = dataclasses.replace(config)

    assert copy.trusted_roots == [rotated]
    assert copy._last_good_trusted_roots == [rotated]


def test_config_replace_honors_static_trust_overrides() -> None:
    """Explicit static roots and SRL overrides must rebuild the snapshot."""
    original = SigningKey.generate()
    replacement = SigningKey.generate().public_key
    original_srl = object()
    replacement_srl = object()

    config = TenuoPluginConfig(
        signing_key=original,
        trusted_roots=[original.public_key],
        revocation_list=original_srl,
    )

    copy = dataclasses.replace(
        config,
        trusted_roots=[replacement],
        revocation_list=replacement_srl,
    )

    assert copy.trusted_roots == [replacement]
    assert copy._last_good_trusted_roots == [replacement]
    assert copy._last_good_revocation_list is replacement_srl


def test_config_snapshot_readiness_is_not_settable() -> None:
    """Readiness is derived from the snapshot, never asserted by a caller."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
    )

    with pytest.raises(TypeError):
        dataclasses.replace(config, _provider_snapshots_ready=True)  # type: ignore[call-arg]


def test_config_snapshot_updates_do_not_leak_between_copies() -> None:
    """A refresh recorded on a worker's copy must not touch the user's config."""
    sk = SigningKey.generate()
    rotated = SigningKey.generate().public_key
    original_srl = object()
    refreshed_srl = object()

    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots_provider=lambda: [sk.public_key],
        revocation_list_provider=lambda: original_srl,
    )
    copy = dataclasses.replace(config)

    copy._record_provider_snapshot(
        trusted_roots=[rotated], revocation_list=refreshed_srl
    )

    assert copy._last_good_trusted_roots == [rotated]
    assert copy._last_good_revocation_list is refreshed_srl
    assert config._last_good_trusted_roots == [sk.public_key]
    assert config._last_good_revocation_list is original_srl


def test_record_provider_snapshot_keeps_untouched_half() -> None:
    """Refreshing one provider must not clear the other's last-known-good value."""
    sk = SigningKey.generate()
    srl = object()

    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
        revocation_list=srl,
    )

    config._record_provider_snapshot(trusted_roots=[SigningKey.generate().public_key])
    assert config._last_good_revocation_list is srl

    config._record_provider_snapshot(revocation_list=object())
    assert len(config._last_good_trusted_roots) == 1


def test_plugin_copy_keeps_enforcing_provider_backed_revocation(monkeypatch) -> None:
    """The worker built from the plugin's copy must still install the SRL.

    Provider-backed SRLs never land in ``config.revocation_list``, so a copy
    that dropped its snapshot would build an Authorizer with no revocation list
    and accept revoked warrants until the first scheduled refresh.
    """
    import tenuo_core  # type: ignore[import-not-found]

    class _FakeAuthorizer:
        instances: list = []

        def __init__(self, *, trusted_roots, **kwargs):
            self.trusted_roots = list(trusted_roots)
            self.srl = None
            type(self).instances.append(self)

        def require_clearance(self, tool, clearance):  # pragma: no cover
            pass

        def set_revocation_list(self, srl):
            self.srl = srl

    _FakeAuthorizer.instances.clear()
    monkeypatch.setattr(tenuo_core, "Authorizer", _FakeAuthorizer)

    sk = SigningKey.generate()
    srl = object()
    config = TenuoPluginConfig(
        key_resolver=EnvKeyResolver(),
        trusted_roots=[sk.public_key],
        revocation_list_provider=lambda: srl,
        revocation_refresh_secs=300,
    )

    plugin = TenuoTemporalPlugin(config)
    interceptor = TenuoWorkerInterceptor(plugin._tenuo_config)
    activity_interceptor = interceptor.intercept_activity(MagicMock())

    assert activity_interceptor._config._last_good_revocation_list is srl
    assert _FakeAuthorizer.instances
    assert all(auth.srl is srl for auth in _FakeAuthorizer.instances)


def test_revocation_list_provider_startup_failure_is_configuration_error() -> None:
    """Startup SRL provider failures fail closed with remediation text."""
    from tenuo.exceptions import ConfigurationError

    sk = SigningKey.generate()

    def provider():
        raise TimeoutError("srl endpoint timed out")

    with pytest.raises(ConfigurationError, match="failed during startup") as exc_info:
        TenuoPluginConfig(
            key_resolver=EnvKeyResolver(),
            trusted_roots=[sk.public_key],
            revocation_list_provider=provider,
        )

    assert isinstance(exc_info.value.__cause__, TimeoutError)
    assert "worker accepts work" in str(exc_info.value)


def test_revocation_list_provider_excludes_static_revocation_list() -> None:
    """Static and provider-backed SRLs cannot both own revocation state."""
    from tenuo.exceptions import ConfigurationError

    sk = SigningKey.generate()
    with pytest.raises(ConfigurationError, match="revocation_list_provider"):
        TenuoPluginConfig(
            signing_key=sk,
            trusted_roots=[sk.public_key],
            revocation_list=object(),
            revocation_list_provider=lambda: None,
        )


def test_revocation_refresh_secs_requires_provider() -> None:
    """A refresh interval without a provider is a configuration error."""
    from tenuo.exceptions import ConfigurationError

    sk = SigningKey.generate()
    with pytest.raises(ConfigurationError, match="revocation_refresh_secs"):
        TenuoPluginConfig(
            signing_key=sk,
            trusted_roots=[sk.public_key],
            revocation_refresh_secs=60,
        )


def test_revocation_refresh_secs_none_by_default() -> None:
    """revocation_refresh_secs defaults to None."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key])
    assert config.revocation_refresh_secs is None


def test_revocation_list_provider_none_by_default() -> None:
    """revocation_list_provider defaults to None."""
    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key])
    assert config.revocation_list_provider is None


def test_plugin_version_reports_tenuo_version() -> None:
    """TenuoTemporalPlugin.version() reports tenuo.__version__ for Temporal 1.36+ heartbeats."""
    import tenuo
    from tenuo.temporal_plugin import TenuoTemporalPlugin

    sk = SigningKey.generate()
    config = TenuoPluginConfig(signing_key=sk, trusted_roots=[sk.public_key])
    plugin = TenuoTemporalPlugin(config)
    assert plugin.version() == tenuo.__version__
    assert plugin.version() != ""
