<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/tenuo-logo-dark.svg">
    <img src="docs/images/tenuo-logo.svg" alt="Tenuo" width="252">
  </picture>
</p>

<p align="center">
  <strong>Task-scoped authorization for AI agents.</strong>
</p>

<p align="center">
  <a href="https://github.com/tenuo-ai/tenuo/actions/workflows/ci.yml"><img src="https://github.com/tenuo-ai/tenuo/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://crates.io/crates/tenuo"><img src="https://img.shields.io/crates/v/tenuo.svg" alt="Crates.io"></a>
  <a href="https://pypi.org/project/tenuo/"><img src="https://img.shields.io/pypi/v/tenuo.svg" alt="PyPI"></a>
  <a href="https://hub.docker.com/r/tenuo/authorizer"><img src="https://img.shields.io/docker/v/tenuo/authorizer?label=docker&sort=semver" alt="Docker"></a>
  <a href="https://tenuo.ai"><img src="https://img.shields.io/badge/docs-tenuo.ai-blue" alt="Docs"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://deepwiki.com/tenuo-ai/tenuo"><img src="https://img.shields.io/badge/Ask-DeepWiki-blue.svg" alt="Ask DeepWiki"></a>
  <a href="https://discord.gg/RnBdfNeH9p"><img src="https://img.shields.io/badge/Discord-join_the_community-5865F2?logo=discord&logoColor=white" alt="Join the Tenuo Discord"></a>
</p>

**Let agents act on real systems with only the authority each task needs.** Every tool call is checked before it runs.

That authority travels as a signed **warrant**. Think of it as an OAuth scope cut down to one task: it names the tools *and the argument values* allowed, expires on its own, and only the agent holding the matching key can use it. It moves with the work across agents and services and can only narrow at each handoff. The service that runs the tool verifies it locally, with no call to a central server.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/readme-task-scope-dark.svg">
    <img src="docs/images/readme-task-scope-light.svg" alt="Authority narrows at each step. The agent's credentials allow any customer and any amount, with no expiry. The task for ticket 4821 allows refunds to customer cus_4821 of $1 to $50 each and emailing them, for 30 minutes. The billing subagent gets only the refund, for 5 minutes. refund(cus_4821, 30) is allowed; refund(cus_4821, 500) and refund(cus_7730, 30) are blocked before they run." width="640">
  </picture>
</p>

**Works with** [OpenAI](./docs/openai.md) · [LangChain](./docs/langchain.md) · [LangGraph](./docs/langgraph.md) · [CrewAI](./docs/crewai.md) · [Google ADK](./docs/google-adk.md) · [AutoGen](./docs/autogen.md) · [MCP](./docs/mcp.md) · [A2A](./docs/a2a.md) · [FastAPI](./docs/fastapi.md) · [Temporal](./docs/temporal.md) · [Hermes Agent](https://github.com/tenuo-ai/hermes-tenuo) · [Claude Code](https://github.com/tenuo-ai/tenuo-claude-code)

Open source (Apache-2.0), with SDKs for Python, TypeScript and Rust. The token format is specified in an [IETF Internet-Draft](https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/), and its attenuation rules are [formally verified](#prior-art) with Alloy and Z3.

## Install

```bash
# Python
pip install tenuo

# TypeScript (beta, Node 20+)
npm install @tenuo/core@beta

# Rust
cargo add tenuo --features sdk
```

**Try it in your browser first:** <a href="https://colab.research.google.com/github/tenuo-ai/tenuo/blob/main/notebooks/tenuo_demo.ipynb"><img src="https://colab.research.google.com/assets/colab-badge.svg" alt="Open In Colab" align="center"></a>

More ways in: [decode a warrant in the Explorer](https://tenuo.ai/explorer/) · [play the agent delegation lab](#try-it-the-ai-agent-delegation-security-lab) · [run the Docker demo](https://tenuo.ai/demo.html) · [read why Tenuo exists](https://niyikiza.com/posts/tenuo-launch/) · [ask questions on Discord](https://discord.gg/RnBdfNeH9p)

<a id="quick-start-from-one-tool-to-delegated-work"></a>

## Quick Start

A support agent may refund one customer, $1 to $50 per refund. Calls outside that are blocked before the function executes. The limit applies to each call, not to a running total. These examples simulate the refund by returning a message.

### Python

Save as `quickstart.py` and run `python quickstart.py`.

```python
from tenuo import Capability, Exact, Range, SigningKey, configure, guard, mint_sync
from tenuo.exceptions import AuthorizationDenied

# Local development setup.
configure(issuer_key=SigningKey.generate(), dev_mode=True, audit_log=False)

@guard(tool="refund")
def refund(customer: str, amount: int) -> str:
    return f"Refunded ${amount} to {customer}"

task = Capability("refund", customer=Exact("cus_4821"), amount=Range(min=1, max=50))

with mint_sync(task, ttl=1800):
    print(refund("cus_4821", 30))

    for customer, amount in [("cus_4821", 500), ("cus_7730", 30)]:
        try:
            refund(customer, amount)
        except AuthorizationDenied:
            print(f"Blocked: ${amount} to {customer}")
```

Output:

```text
Refunded $30 to cus_4821
Blocked: $500 to cus_4821
Blocked: $30 to cus_7730
```

<a id="typescript--beta"></a>

<details>
<summary><strong>TypeScript (beta)</strong>: the same example, same output</summary>

Save as `quickstart.mts` and run `npx tsx quickstart.mts`.

```typescript
import { AuthorizationDeniedError, createTenuo, exact, range } from "@tenuo/core";

// Local development setup: this process holds the issuance key.
const tenuo = createTenuo({
  root: createTenuo.issuerKeyFromBytes(createTenuo.generateIssuerKey()),
});

const refund = tenuo.tool(
  {
    execute: async ({ customer, amount }: { customer: string; amount: number }) =>
      `Refunded $${amount} to ${customer}`,
  },
  {
    capability: "refund",
    allow: { customer: exact("cus_4821"), amount: range({ min: 1, max: 50 }) },
  },
);

const session = tenuo.session({ tools: [refund], ttlSeconds: 1800 });

await tenuo.withSession(session, async () => {
  console.log(await refund.execute({ customer: "cus_4821", amount: 30 }));

  for (const [customer, amount] of [["cus_4821", 500], ["cus_7730", 30]] as const) {
    try {
      await refund.execute({ customer, amount });
    } catch (error) {
      if (!(error instanceof AuthorizationDeniedError) ||
          error.code !== "TENUO_CONSTRAINT_VIOLATION") throw error;
      console.log(`Blocked: $${amount} to ${customer}`);
    }
  }
});
```

For the [TypeScript guide](./tenuo-ts/README.md)'s development examples, set `NODE_ENV=development`.

</details>

These examples keep issuance and enforcement in one process for development. Python's `dev_mode=True` also relaxes trust-root and audit-log checks. To enforce limits against an untrusted agent, keep issuance keys outside its reach and verify at a tool service or gateway it cannot bypass. The [MCP walkthrough](./docs/mcp.md) shows that setup with a server that holds only the issuer's public key. The [Production Guide](./docs/production-guide.md) covers enforcement modes, rollout, and key management.

Leaving the scoped block ends its local authorization context; it does not revoke a signed warrant. Keep warrant lifetimes short.

**Continue with:** [Python guide](./docs/quickstart.md) · [TypeScript guide](./tenuo-ts/README.md) · [Rust guide](#rust) · [MCP walkthrough](./docs/mcp.md)

## Delegate Across Boundaries

A task can move between agents, frameworks, and services while retaining its authorization limits. Tenuo works alongside your existing identity and policy systems.

- **Across frameworks and runtimes.** Delegate between agents and services using different languages and frameworks.
- **Across organizations and trust domains.** Grant limited authority to others and independently verify the authority you receive.
- **Online or air-gapped.** Verify locally without contacting a central authorization service, using provisioned trust keys and local revocation state.

```text
Issuer                  Orchestrator               Worker
Grants authority   →    Narrows for a subtask   →   Presents warrant
                                                    ↓
                                               Receiving service
                                               Verifies before acting
```

For example, a Python orchestrator can delegate a narrower warrant to a TypeScript worker calling a Rust service. The receiving service verifies the chain against its configured trusted roots, then checks the caller's proof of possession and the requested action against the warrant.

A delegated warrant can only narrow its parent.

**Examples:** [Python delegation example](#python-delegation-example) · [TypeScript delegation guide](./tenuo-ts/README.md#delegate-to-another-agent)

<a id="python-delegation-example"></a>

<details>
<summary>Python delegation example</summary>

```python
from tenuo import Exact, Range, SigningKey, Warrant
from tenuo.exceptions import MonotonicityError

issuer = SigningKey.generate()
support_agent = SigningKey.generate()
billing_agent = SigningKey.generate()

# The support agent gets one ticket's worth of authority for 30 minutes.
task = (Warrant.mint_builder()
    .capability("refund", customer=Exact("cus_4821"), amount=Range(min=1, max=50))
    .capability("send_email", to=Exact("cus_4821"))
    .holder(support_agent.public_key)
    .ttl(1800)
    .mint(issuer))

# It hands the billing subagent only the refund, for 5 minutes.
billing = (task.grant_builder()
    .capability("refund", customer=Exact("cus_4821"), amount=Range(min=1, max=50))
    .holder(billing_agent.public_key)
    .ttl(300)
    .grant(support_agent))
print("Billing subagent can call:", billing.tools)

try:
    (task.grant_builder()
        .capability("refund", customer=Exact("cus_4821"), amount=Range(min=1, max=500))
        .holder(billing_agent.public_key)
        .ttl(300)
        .grant(support_agent))
except MonotonicityError:
    print("Rejected: a handoff cannot raise the refund limit")
```

</details>

Sensitive actions can also require a [signed human approval](./docs/approvals.md).

**Explore:** [Python MCP delegation demo](./tenuo-python/examples/mcp/mcp_delegation_demo.py) · [Security model](./docs/security.md) · [Supported integrations](#integrate-at-the-boundary-you-control)

## Integrate at the Boundary You Control

Tenuo uses the same warrant format and attenuation rules everywhere. Pick the enforcement point that fits. Authority crosses these boundaries without translation.

| Enforcement point | Use it when | Integrations | Start here |
|-------------------|-------------|--------------|------------|
| **Inside the agent runtime** | You own the application and want the shortest path to enforcement | Python functions, OpenAI, LangChain, LangGraph, Google ADK, CrewAI, AutoGen, Hermes Agent, Rust `Guard` | [`@guard`](./docs/quickstart.md), [OpenAI](./docs/openai.md), [Hermes](./docs/hermes.md), [Rust](#rust), [framework guides](#documentation) |
| **At the MCP tool server** | Agents call tools across a process or vendor boundary | FastMCP, official MCP SDK, custom MCP servers | [MCP guide](./docs/mcp.md) |
| **At an API or service edge** | Multiple agent runtimes share the same downstream services | FastAPI, authorizer sidecar, gateway, Kubernetes | [FastAPI](./docs/fastapi.md), [Kubernetes](./docs/kubernetes.md) |
| **Inside a durable workflow** | Authority must survive retries, queues, and long-running execution | Temporal | [Temporal guide](./docs/temporal-reference.md) |
| **At an agent handoff** | One agent delegates part of a task to another agent | A2A, MCP warrant stacks | [A2A guide](./docs/a2a.md), [delegation demo](./tenuo-python/examples/mcp/mcp_delegation_demo.py) |

These are deployment choices for one authorization system. A warrant can be verified anywhere its issuer is trusted, and every delegated warrant must remain within its parent.

---

## Security Boundaries

Tenuo checks the warrant and the actual tool arguments before an action executes. Enforcement must run at a boundary the agent cannot modify or bypass; an in-process guard alone does not isolate an untrusted agent.

Tenuo complements your identity system and policy controls. Use a container or VM when you need process isolation. For disconnected deployments, provision trusted keys and revocation state in advance; offline verification cannot discover revocations it has not received.

See the [security model](./docs/security.md) for guarantees and limitations.

## Deploying to Production

The self-hosted core and sidecar are Apache-2.0 and run entirely in your infrastructure, with no external calls at verification time.

**Self-hosted checklist:**

- Store signing keys in a secrets manager (Vault, AWS Secrets Manager, GCP Secret Manager). Keep them out of environment variables
- Configure `trusted_roots` with your control plane's public keys
- Ensure `dry_run` is disabled and warrants are required in all enforcement points
- Enable audit callbacks and metrics for observability

See the [Production Guide](./docs/production-guide.md) for enforcement modes, gradual rollout, and key management, and the [Security Model](https://tenuo.ai/security) for the full threat model.

### Tenuo Cloud (Optional)

[Tenuo Cloud](https://cloud.tenuo.ai/) is an optional managed control plane for issuance, key rotation, hosted revocation distribution, observability, and multi-tenant isolation. Verification stays local. Self-hosted Tenuo already verifies warrants and signed revocation lists (SRLs) in your own infrastructure.

---

## Docker & Kubernetes

Run `docker compose up` for the [orchestrator → worker → authorizer demo](https://tenuo.ai/demo.html). Images are on [Docker Hub](https://hub.docker.com/u/tenuo) (`tenuo/authorizer` for the verification sidecar, `tenuo/control` as a reference control plane). For Helm, see the [chart README](./charts/tenuo-authorizer) and the [Kubernetes guide](./docs/kubernetes.md).

---

## Documentation

| Resource | Description |
|----------|-------------|
| **[Quickstart](https://tenuo.ai/quickstart)** | Get running in 5 minutes |
| **[Concepts](https://tenuo.ai/concepts)** | How warrants and attenuation work |
| **[Constraints](https://tenuo.ai/constraints)** | All 11 constraint types explained |
| **[Security](https://tenuo.ai/security)** | Threat model and guarantees |
| **[AI Agent Delegation Security Lab](./labs/agent-delegation/README.md)** | A hands-on lab: six agents, one rogue |

**Framework guides:** [OpenAI](https://tenuo.ai/openai) · [LangChain](https://tenuo.ai/langchain) · [LangGraph](https://tenuo.ai/langgraph) · [CrewAI](https://tenuo.ai/crewai) · [Google ADK](https://tenuo.ai/google-adk) · [AutoGen](https://tenuo.ai/autogen) · [Hermes Agent](https://tenuo.ai/hermes) · [MCP](https://tenuo.ai/mcp) · [A2A](https://tenuo.ai/a2a) · [FastAPI](https://tenuo.ai/fastapi) · [Temporal](https://tenuo.ai/temporal)

### AI Coding Agents

Install Tenuo's implementation skill so a supported coding agent can place
authorization at the effect boundary, use the SDK version in your project, and
generate both allow and deny-before-effect tests:

```bash
npx skills add tenuo-ai/tenuo --skill tenuo-agent-authorization
```

Or install all Tenuo skills directly in Claude Code via the built-in plugin marketplace:

```text
/plugin marketplace add tenuo-ai/tenuo
/plugin install tenuo@tenuo
```

The skill distinguishes an in-process guardrail from an independently enforced
boundary and reports the guarantee and remaining bypasses explicitly. It does
not ask the agent to reimplement Tenuo's cryptography or protocol.

## Try It: The AI Agent Delegation Security Lab

A travel assistant made of six AI agents is booking a spring-break trip. One of them has been told to do something it shouldn't. Secure the system so the trip still happens and the rogue agent gets nowhere.

```bash
git clone https://github.com/tenuo-ai/tenuo
cd tenuo/labs/agent-delegation
npm install
npm run lab
```

Five main levels plus two optional bosses, no agent-framework experience needed. Book the trip, stop the rogue agent, and learn why each handoff should carry only the authority its task needs. Runs offline with free retries and no API key. The guide is at [tenuo.ai/lab](https://tenuo.ai/lab/); the code is in [`labs/agent-delegation`](./labs/agent-delegation/README.md).

---

## Requirements

Python 3.9–3.14 on Linux, macOS and Windows, with prebuilt wheels for Linux (x86_64, aarch64), macOS (arm64) and Windows (x64); other platforms build from source and need Rust. The TypeScript SDK is in beta and needs Node 20+.

<a id="optional-dependencies"></a>

Framework integrations are optional extras, for example `pip install "tenuo[langchain]"`. The [Python quickstart](./docs/quickstart.md#install) lists them all.

---

## Rust

The `tenuo` crate is the protocol core; its `sdk` feature adds the enforcement surface: a guard that checks a call before it runs, delegation, an observe mode, and MCP and HTTP transports. Use it for authorizer sidecars, gateways, MCP servers built on `rmcp`, and any service that needs enforcement without a Python runtime.

```bash
cargo add tenuo --features sdk
```

The [Rust guide](./tenuo-core/README.md#rust-sdk-sdk-feature) has a runnable example, and the API docs are on [docs.rs/tenuo](https://docs.rs/tenuo).

---

## How It Works

Tenuo is capability-based authorization. A warrant is a capability: a signed grant that lists the tools an agent may call, the argument values it may pass, the key that may use it, and when it expires. The warrant travels with the request. The verifier uses the trusted issuer key and locally available revocation state.

**Holder-bound.** Every warrant names a public key. Every call carries a signature from that key over the warrant, the tool, the exact arguments, and a short time window. A copied warrant is useless without the key.

**Verified offline.** The warrant carries its own authority and signature. Checking it needs no lookup and no network. Checks run in under 50 μs, and enforcement keeps working when the control plane is down.

**Only narrows.** Delegation mints a child warrant signed by the parent's holder. The verifier walks the whole chain from a trusted root to the leaf. Each link may drop tools, tighten constraints, or shorten expiry. No delegated warrant can exceed its parent.

**Limits a hijacked agent.** The check never asks the model. It runs at the tool boundary, on the real arguments, after the model has chosen what to call. A hijacked agent can only make the calls its warrant already allowed.

See [Concepts](https://tenuo.ai/concepts) for the model and [Related Work](./docs/related-work.md) for how this compares to Biscuit, Macaroons, UCAN, and [CaMeL](https://arxiv.org/abs/2503.18813).

---

## Why Tenuo?

IAM answers who you are. Tenuo answers what this workload may do for this task, right now. Agents stay free to plan and pick tools. The warrant still applies after they choose.

| Existing limitation | Tenuo |
|---------------------|-------|
| IAM typically grants authority by identity or role | Warrants limit authority to the current task |
| Conventional agent handoffs do not carry the original authorization context | Authority travels with the work and can only narrow |
| Plain bearer tokens can be copied or replayed | Every warrant is bound to the key using it |
| Central policy checks introduce a runtime dependency | Signed authority is verified locally at execution |
| Generic string matching can disagree with downstream systems | [Semantic constraints](https://tenuo.ai/constraints) interpret arguments as the target does ([why this matters](https://niyikiza.com/posts/cve-2025-66032/)) |

Signed authorization receipts are opt-in when you need to show why a call was allowed or denied.

---

## Prior Art

Tenuo builds on capability token ideas described in [CaMeL](https://arxiv.org/abs/2503.18813) (Debenedetti et al., 2025). Inspired by [Macaroons](https://research.google/pubs/pub41892/), [Biscuit](https://www.biscuitsec.org/), and [UCAN](https://ucan.xyz/).

The token format and delegation protocol are specified in [Attenuating Authorization Tokens for Agentic Delegation Chains](https://datatracker.ietf.org/doc/draft-niyikiza-oauth-attenuating-agent-tokens/), an active individual Internet-Draft in the IETF OAuth Working Group. The attenuation rules are checked with a bounded Alloy model, a Tamarin model of chain linkage, Z3 lemmas and property tests, and independent implementations agree with all 229 test vectors. See [formal checks](docs/formal_verification/README.md).

See [Related Work](https://tenuo.ai/related-work) for detailed comparison.

---

## Featured In

- [TLDR InfoSec](https://tldr.tech/infosec/2026-01-13) - "The Map is not the Territory: The Agent-Tool Trust Boundary"
- [TLDR InfoSec](https://tldr.tech/infosec/2025-12-15) - "Capabilities Are the Only Way to Secure Agent Delegation"
- [Awesome Object Capabilities](https://github.com/dckc/awesome-ocap) - Curated list of capability-based security resources
- [Awesome LangChain](https://github.com/kyrolabs/awesome-langchain)
- [Awesome LLM Agent Security](https://github.com/wearetyomsmnv/Awesome-LLM-agent-Security)
- [Awesome LLMSecOps](https://github.com/wearetyomsmnv/Awesome-LLMSecOps)

---

## Etymology

**Tenuo** (/tɛn-ju-oʊ/ • *Ten-YOO-oh*)

From Latin *tenuare*: "to make thin; to attenuate."
Authority starts broad at the root and is **attenuated** as it flows down the delegation chain.

---

## Contributing

Tenuo is Apache-2.0 and built in the open. The core is Rust, with Python and TypeScript SDKs on top. Good places to start:

- **Framework integrations.** Adapters live in `tenuo-python/tenuo/`. The [integration guide](tenuo-python/docs/integration-guide.md) covers the required API patterns and invariant tests. [OpenAI](tenuo-python/tenuo/openai.py) and [Google ADK](tenuo-python/tenuo/google_adk/guard.py) are good templates.
- **Constraint types.** There are 11 today. A new one has to parse input the same way the target system does.
- **The Rust SDK.** Adapters for Rust agent frameworks are open ground.
- **The TypeScript SDK.** It is in beta and needs real-world use.
- **Docs and examples.** If a guide confused you, that is a bug worth filing.

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, tests, and the PR process. Questions and ideas are welcome on [Discord](https://discord.gg/RnBdfNeH9p).

**Security issues**: Email security@tenuo.ai with PGP ([key](./SECURITY_PUBKEY.asc)). Please do not open public issues for these.

---

## License

Apache-2.0. See [LICENSE](LICENSE) for details.
