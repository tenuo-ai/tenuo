# Microsoft Agent Framework sample

Microsoft's [task-scoped authority middleware sample](https://github.com/microsoft/agent-framework/blob/b2a0b47cfe86d2e95d2472d77bf39c2db5f09159/python/samples/02-agents/middleware/task_scoped_authority_middleware.py)
uses Tenuo warrants in a `FunctionMiddleware`. A coordinator delegates authority
to read one invoice and refund up to 4,000 cents on that invoice. The middleware
checks each tool call before invoking its continuation and returns a denial as
the tool result when the call is outside the grant.

## Compatibility check

[CI runs and results](https://github.com/tenuo-ai/tenuo/actions/workflows/microsoft-agent-framework-sample.yml)
are available for the following pinned configuration:

| Component | Version |
|---|---|
| Published Python package `tenuo` | `0.3.10` |
| `agent-framework-core` | `1.26.0` |
| `agent-framework-foundry` | `1.16.2` |
| Python | `3.11.14` |
| CI runner | Ubuntu 24.04 |
| Upstream commit | `b2a0b47cfe86d2e95d2472d77bf39c2db5f09159` |

The [dependency lock](https://github.com/tenuo-ai/tenuo/blob/64971f823d0e20459525265275c00ec1606f416f/tests/compatibility/microsoft-agent-framework/requirements.txt)
pins transitive packages too. The [source manifest](https://github.com/tenuo-ai/tenuo/blob/64971f823d0e20459525265275c00ec1606f416f/tests/compatibility/microsoft-agent-framework/upstream.json)
records the sample path and SHA-256. CI downloads the unchanged source at that
commit, verifies its hash, and imports it against the published Tenuo wheel.
It does not build or import the SDK from this checkout.

The check exercises the upstream warrant delegation, middleware, and actual
`FunctionTool` bodies with deterministic invocation contexts. It verifies:

- An authorized invoice read succeeds.
- A 4,000-cent refund on `INV-4471` executes exactly once.
- Refunds on `INV-5102`, above the delegated ceiling, or at zero or negative
  amounts return denials without calling the continuation or changing the
  sample's refund ledger.
- Both dictionary arguments and the tool's Pydantic input model work.
- A missing parent warrant chain or an authorization exception prevents execution.

No model client is created. The harness supplies `FunctionInvocationContext`
and a continuation that invokes the real tool, rather than running an agent's
model/tool loop. This checks the sample's authorization path, not model behavior,
Foundry authentication, agent orchestration, streaming, or human approval.
The upstream `main()` remains a separate live-model example requiring the
Foundry configuration described in its source. This is a check of one pinned
sample configuration, not a version range for a Tenuo Agent Framework adapter.

## Reproduce locally

From the repository root, with Python 3.11.14 installed:

```bash
python3.11 -m venv /tmp/tenuo-maf-check
/tmp/tenuo-maf-check/bin/python -m pip install --only-binary=:all: -r tests/compatibility/microsoft-agent-framework/requirements.txt
/tmp/tenuo-maf-check/bin/python -m pip check
export TENUO_MAF_SAMPLE="$(mktemp -d /tmp/tenuo-maf.XXXXXX)/sample.py"
python3.11 tests/compatibility/microsoft-agent-framework/fetch_sample.py "$TENUO_MAF_SAMPLE"
/tmp/tenuo-maf-check/bin/python -I -m pytest tests/compatibility/microsoft-agent-framework/test_sample.py -v --tb=short
```

The fetch requires network access; the tests require no model credentials or
network services. The harness disables `.env` loading during sample import.
A failed assertion or source checksum mismatch exits nonzero. CI prints installed
versions and uploads the JUnit results for diagnosis.

When updating the sample, review its changes, update the commit and checksum in
`upstream.json`, regenerate the dependency lock from `requirements.in`, and rerun
the check before changing the documented versions.
