---
title: "Integration Compatibility Matrix"
description: "Supported versions of Tenuo packages and upstream libraries."
---

# Integration Compatibility Matrix

**Artifact versions updated**: 2026-11-24

Tracks compatibility between Tenuo artifacts and upstream integration libraries.

## Tenuo artifacts (0.3.10)

These artifacts share the same protocol line. TypeScript stays on the
`beta` npm dist-tag (`0.3.10-beta.0`).

Warrants using [optional arguments](constraints.md#optional-arguments-rust-core)
require compatible verifiers. Upgrade receivers before issuing these warrants.
Required-only warrant encodings remain unchanged.

Since 0.3.8, delegation also permits narrowing previously undeclared arguments
and omitting optional arguments when the child rejects unknown arguments.
Upgrade verifiers before issuing chains using these forms; older verifiers
reject them. Host-policy receipt hashes now use normalized constraint
expressions across Python and TypeScript; existing signed receipts remain
verifiable.

| Artifact | Package | Version |
|----------|---------|---------|
| Rust core | `tenuo` | 0.3.10 |
| WASM | `tenuo-wasm` | 0.3.10 |
| Python | `tenuo` / `tenuo_core` | 0.3.10 |
| TypeScript | `@tenuo/core` | 0.3.10-beta.0 |
| TypeScript MCP | `@tenuo/mcp` | 0.3.10-beta.0 |

`make version-check` (and the CI job of the same name) fails if the Rust,
Python, and WASM crate versions or `tenuo.__version__` diverge, or if either
TypeScript package does not start with the same `MAJOR.MINOR.PATCH`. Runnable
TypeScript examples must pin that package version as well.

## Upstream sample checks

- [Microsoft Agent Framework](microsoft-agent-framework.md): pinned task-scoped
  authority middleware sample tested against the published `tenuo==0.3.10` wheel,
  with allowed and denied tool calls and no model credentials.

## Supported Versions

| Integration | Minimum (pyproject) | Recommended | Latest Tested | Status | Notes |
|-------------|---------------------|-------------|---------------|--------|-------|
| **OpenAI** | 1.0.0 | 2.x / 3.x | 3.36.0 | Stable | Agents SDK (`openai-agents`) tested at 0.24.0. CrewAI still requires `openai<3`. |
| **OpenAI Agents** | 0.1 (via openai extra) | latest | 0.24.0 | Stable | Guardrail conversion covered by smoke + adapter tests. |
| **CrewAI** | 1.5.0 | 1.x latest | 1.15.28 | Stable | `GuardedCrew` needs the `crewai.hooks` API (1.5.0+). Pins `openai<3` and `mcp~=1.28` — do not co-install with FastMCP 4 / OpenAI 3 in one env. |
| **Hermes Agent** | 0.20 (plugin floor) | latest | upstream `main` (nightly) | Supported | Official plugin package, `hermes-tenuo` 0.1.3. Requires `tenuo>=0.3.2`. |
| **AutoGen** | 0.7.0 | 0.7+ latest | 0.7.5 | Stable | Use `autogen-agentchat` / `autogen-ext` (not stale `0.0.x` squat packages). |
| **LangChain** | 0.2.0 | 1.x latest | 1.4.7 / core 1.6.13 | Stable | |
| **LangGraph** | 1.0 on Python 3.10+; 0.2.0 on Python 3.9 | 1.x latest | 1.2.16 | Stable | Requires `langchain-core>=0.2.27`. On Python 3.10+, the extra also installs `langgraph-prebuilt>=1.0.2`, the first release with the `ToolNode(wrap_tool_call=)` hook that `TenuoToolNode` needs; on older lines it raises `RuntimeError` at construction. |
| **MCP** | 1.9.4 | 1.x or 2.x | 1.30.0 and 2.3.0 | Stable | Python `tenuo.mcp` supports MCP SDK 1.9.4+ and 2.x (streamable-HTTP transport shape settled in 1.9.4). |
| **FastMCP** | 3.2.1 | 3.x or 4.x | 3.4.11 and 4.1.3 | Stable | FastMCP 4 requires MCP SDK 2.x. Denials are a real `ToolResult` subclass (`isError=True` on the wire) on every line. |
| **Google ADK** | 0.1.0 | latest | 2.14.0 | Stable | Guard and resolver tests cover 0.1.0 and 2.14.0. Real plugin/Runner and code-executor refusal tests cover 2.14.0. |
| **Temporal** | 1.33.0 | 1.x latest | 1.37.0 | Stable | The `temporal` extra and weekly minimum-version job both floor at 1.33.0. `SimplePlugin` is required by `TenuoTemporalPlugin`; `temporalio>=1.36.0` requires Python `>=3.11` (`1.35.0` on Python 3.10). |
| **FastAPI** | 0.100.0 | latest | 0.159.1 | Stable | Works with Starlette 1.9.0. |
| **A2A** | Starlette 0.27 / httpx 0.24 | latest | Starlette 1.9.0 / httpx 0.28.1 | Stable | No upstream A2A SDK dependency. The `a2a` extra installs Starlette (`A2AServer`) and httpx (`A2AClient`). Covered by the main CI suite, not the weekly matrix. |
| **Starlette** | (via fastapi/a2a) | latest | 1.9.0 | Stable | Pulled by FastAPI / A2A. |

> **Version Philosophy**: Tenuo uses **permissive constraints** in `pyproject.toml` to maximize compatibility. We **warn at runtime** (not fail) if you have a version with known issues. This lets you try Tenuo without upgrading your entire stack.
>
> **Runtime Warnings**: If you import a Tenuo integration with a version that has known issues, you'll see a warning like:
> ```
> Tenuo compatibility notice: openai==1.2.0
>   Issue: OpenAI 1.0-1.5 may have httpx compatibility issues
>   Recommendation: Upgrade to openai>=1.6 if you encounter this issue
> ```

### Status Legend
- **Stable**: Production-ready, actively tested
- **Supported**: Official integration with maintained documentation and dedicated compatibility testing
- **Beta**: Works but may have rough edges
- **In Development**: Not yet released
- **Deprecated**: No longer supported

---

## Known Issues

### OpenAI
**Current Status**: Stable (1.x minimum, 2.x/3.x latest)

**Version Notes**:
- OpenAI Python 3.x is supported by `tenuo.openai` and the Agents SDK guardrails.
- CrewAI 1.15.x still requires `openai>=2.30,<3`, so a single environment cannot pin both CrewAI-latest and OpenAI 3.x.

### CrewAI
**Current Status**: Stable

**Version Notes**:
- **< 1.5.0**: No `crewai.hooks` package, so `GuardedCrew` / `CrewAIGuard.register()` raise `ImportError`. The extra now floors at 1.5.
- **1.0.x**: Requires explicit `backstory` for Agent and `expected_output` for Task. Tenuo warns at runtime.
- **1.15.x**: Depends on `mcp~=1.28` and `openai<3`. FastMCP 4 / MCP 2.x must be tested in a separate environment (CI `mcp-smoke` job).

### AutoGen
**Current Status**: Stable

**Version Notes**:
- Install `autogen-agentchat>=0.7` and `autogen-ext[openai]>=0.7`. Avoid resolving the unrelated `0.0.x` packages on PyPI.

### LangChain / LangGraph
**Current Status**: Stable on 0.2+ and 1.x

**Version Notes**:
- **langchain-core 0.2.0-0.2.26**: Incompatible with `langgraph>=0.2` (runtime warning).
- The `langgraph` extra installs LangGraph 1.0+ and `langgraph-prebuilt>=1.0.2`
  on Python 3.10+. Python 3.9 retains the older dependency floor and supports
  the basic node/decorator paths, rather than `TenuoToolNode`.
- **`TenuoToolNode`**: needs `langgraph-prebuilt>=1.0.2`. Earlier prebuilt releases (including every LangGraph 0.x line) have no `ToolNode(wrap_tool_call=)` hook, so `TenuoToolNode` raises `RuntimeError` and its tests skip on the 0.2.0 floor. `guard_node`, `tenuo_node` and the `@guard` path work from 0.2.0. Check `tenuo.langgraph.WRAP_TOOL_CALL_SUPPORTED` at runtime.
- LangChain / LangGraph 1.x validated in the hosted compatibility matrix on 2026-10-21.

### MCP / FastMCP
**Current Status**: Stable on MCP 1.x+2.x and FastMCP 3.x+4.x

**Version Notes**:
- MCP SDK < 1.9.4: `mcp.client.streamable_http` is missing or yields two values instead of the `(read, write, get_session_id)` triple `tenuo.mcp` unpacks, and `CallToolRequestParams.meta` is absent on early 1.x. The extras now floor at 1.9.4.
- FastMCP 3.x historically paired with MCP SDK 1.x; FastMCP 4.x requires MCP SDK 2.x.
- Middleware denials are a `ToolResult` subclass on every line: FastMCP 4 only normalizes `ToolResult` returns, `ToolResult.is_error` exists from FastMCP 3.4 onward, and FastMCP's own caching / response-limiting middleware read `.content` / `.structured_content` directly.
- FastMCP 4 stamps only `_meta.fastmcp.version` on the middleware params for version-pinned calls; the `tenuo` block is merged in from the request context.

### Google ADK
**Current Status**: Stable (latest tested 2.12.0)

**Version Notes**:
- Minimum extra is `google-adk>=0.1`. Version 2.12.0 is validated with GuardBuilder / before_tool tests.

### Temporal
**Current Status**: Stable

**Version Notes**:
- **1.33.0**: Floor of the `temporal` extra (raised from 1.23.0 in #739).
- **1.23.0**: First release with `SimplePlugin`, which `TenuoTemporalPlugin` needs. This is historical context, not the supported floor.
- **1.36.0+**: Requires Python `>=3.11` (`temporalio 1.35.0` is the final release supporting Python 3.10) and adds `Plugin.version()` reporting in worker heartbeats.
- **1.38.0+ (upcoming)**: Dynamic Nexus operations (`RawValue` inputs) and context-free `@temporal_operation(self, client, input)` handlers are supported by `tenuo.temporal`.
- Replay safety and live Temporal jobs run in the weekly compatibility matrix.

### Hermes Agent
**Current Status**: Supported

**Version Notes**:
- **0.20**: Declared package floor for the `hermes-tenuo` plugin.
- Dedicated CI in [hermes-tenuo](https://github.com/tenuo-ai/hermes-tenuo) loads the plugin through upstream Hermes `main`'s plugin loader every night.
- Calls a plugin makes through `ctx.dispatch_tool()` do not pass through `pre_tool_call`. See [Coverage](./hermes#coverage).

### A2A
**Current Status**: Stable

**Version Notes**:
- Tenuo implements the A2A wire protocol itself. There is no upstream A2A SDK to pin.
- **Starlette 0.27 / httpx 0.24**: floors of the `a2a` extra. The A2A adapter suites pass at both the floors and at Starlette 1.9.0 / httpx 0.28.1 (hosted CI, 2026-10-21).

### FastAPI
**Current Status**: Stable

**Version Notes**:
- Works with current FastAPI / Starlette 1.x line. Configure trusted issuers via `configure_tenuo` or global `tenuo.configure(trusted_roots=...)`.

---

## Version Testing Status

Last verified: 2026-10-21 (local adapter probes plus the hosted compatibility matrix)

| Integration | Minimum Version | Latest Version | Nightly/Pre-release |
|-------------|----------------|----------------|---------------------|
| OpenAI | Pass (1.6.0; package floor is 1.0) | Pass (3.36.0) | Not tested |
| OpenAI Agents | — | Pass (0.24.0) | Not tested |
| CrewAI | Pass (1.5.0) | Pass (1.15.28) | Not tested |
| AutoGen | Pass (0.7.0) | Pass (0.7.5) | Not tested |
| Hermes Agent | Not pinned (floor: 0.20) | — | Pass (upstream `main`, nightly) |
| LangChain | Pass (0.2.x) | Pass (1.4.7) | Not tested |
| LangGraph | Pass (0.2.0; `TenuoToolNode` tests skip) | Pass (1.2.16) | Not tested |
| MCP | Pass (1.9.4) | Pass (1.30.0 / 2.3.0) | Not tested |
| FastMCP | Pass (3.2.1) | Pass (3.4.11 / 4.1.3) | Not tested |
| Google ADK | Pass (0.1+) | Pass (2.12.0) | Not tested |
| Temporal | Pass (1.33.0) | Pass (1.37.0) | Pass (1.38.0-dev) |
| FastAPI | Pass (0.100+) | Pass (0.159.1) | Not tested |
| A2A | Pass (Starlette 0.27 / httpx 0.24) | Pass (Starlette 1.9.0 / httpx 0.28.1) | Not tested |

**Testing Cadence**:
- Main CI: installs OpenAI, Agents SDK, AutoGen, Google ADK, LangChain/LangGraph, FastAPI, CrewAI, MCP, Temporal (where Python allows)
- Hermes Agent: dedicated nightly compatibility tests in the `hermes-tenuo` repository against upstream Hermes `main`
- MCP / FastMCP: dedicated dual-line `mcp-smoke` CI jobs (latest `FastMCP 3` + MCP 1.x, `FastMCP 4` + MCP 2.x) gated by `scripts/check_installed_majors.py` so CrewAI's MCP 1.x pin cannot hide regressions; the 3.2.1 floor runs in the weekly matrix
- Weekly compatibility matrix: minimum + latest per integration (including FastAPI, Google ADK, MCP, FastMCP, Temporal)

---

## Deprecation Timeline

### Scheduled Deprecations
None currently scheduled.

### Watching
- **CrewAI**: OpenAI 3 / MCP 2 adoption path
- **OpenAI**: 3.x ecosystem adoption alongside Agents SDK
- **LangChain/LangGraph**: joint 1.x compatibility surface
- **FastMCP**: 4.x + MCP SDK 2.x as the default server stack
- **Google ADK**: 2.x plugin / callback API stability
- **Temporal**: `SimplePlugin` / sandbox restriction changes

---

## Reporting Compatibility Issues

If you encounter compatibility issues:

1. **Check this matrix** for known issues
2. **Search existing issues**: [Integration label](https://github.com/tenuo-ai/tenuo/labels/integration)
3. **Open new issue** with:
   - Integration name and version
   - Tenuo version
   - Python version
   - Minimal reproduction case
   - Error message/traceback

**Issue Template**: Use the "Integration Compatibility" template when creating issues.

---

## Changelog References

Quick links to upstream changelogs:

- [OpenAI Python Changelog](https://github.com/openai/openai-python/releases)
- [OpenAI Agents SDK](https://github.com/openai/openai-agents-python/releases)
- [CrewAI Releases](https://github.com/joaomdmoura/crewAI/releases)
- [AutoGen Changelog](https://github.com/microsoft/autogen/releases)
- [LangChain Changelog](https://python.langchain.com/changelog)
- [LangGraph Releases](https://github.com/langchain-ai/langgraph/releases)
- [MCP Releases](https://github.com/modelcontextprotocol/python-sdk/releases)
- [FastMCP Releases](https://github.com/PrefectHQ/fastmcp/releases)
- [Google ADK Releases](https://github.com/google/adk-python/releases)
- [Temporal Python SDK Releases](https://github.com/temporalio/sdk-python/releases)
- [FastAPI Releases](https://github.com/fastapi/fastapi/releases)

---

## Maintenance Policy

Tenuo maintains compatibility with:
- **Latest major version** + previous major version
- **Latest 2 minor versions** within supported major
- **Minimum version** as declared in `pyproject.toml`

**Example**: If latest is 2.5.0, we support:
- 2.5.x (latest)
- 2.4.x (previous minor)
- 1.x.x (previous major, best-effort)
- Minimum declared version (tested for in-repo adapters)

Separately distributed integrations publish their package floor and run compatibility tests in their own repository. Their matrix row identifies the tested upstream target and cadence.

---

## Contributing

Help us maintain compatibility:

1. **Report issues early**: Beta test new releases
2. **Add smoke tests** in `tenuo-python/tests/e2e/test_smoke.py` for new public APIs
3. **Update this matrix** when validating a new upstream major
