# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.11] - 2026-12-12

### Upgrade notes

- Constraint denials use new reason text (see Changed). Code that matched
  "value does not match constraint" should match the `constraint_mismatch`
  violation kind instead.
- The Helm chart sets `serviceAccount.automount: false` by default; the
  authorizer does not call the Kubernetes API. Set it to `true` if your
  deployment relied on the mounted token.
- The `tenuo` crate declares `rust-version = "1.88"`.

### Added

- Python warrant builders accept `.extension(key, bytes)` for signed application
  metadata on root and attenuated warrants. `tenuo.*` keys remain reserved for
  dedicated protocol APIs; custom metadata does not grant authority. The Rust
  owned attenuation builder now enforces the existing extension count, key-byte
  length, and value-size limits, which this builder previously omitted. All
  warrant builders reject outputs exceeding the decoder’s 64 KiB encoded-warrant
  limit, including CBOR overhead and the signed envelope.

- **`tenuo::SignatureAlgorithm`** and algorithm-aware accessors: `algorithm()`, `as_bytes()`, `to_vec()` and `from_algorithm_bytes()` on `PublicKey` and `Signature`, and `algorithm()`, `generate_for()`, `from_algorithm_bytes()` and `secret_bytes()` on `SigningKey`. Ed25519 is the only algorithm. The wire format and the fixed-size Ed25519 methods are unchanged.
- **`tenuo::aat`: verify ML-DSA signatures** (Rust, behind the new
  `aat-ml-dsa` feature, which adds the `ml-dsa` crate). A trust anchor, a
  holder's `cnf.jwk` and a PoP JWT may use an ML-DSA-44, ML-DSA-65 or
  ML-DSA-87 key (FIPS 204), with the `alg` values and the `AKP` key type of
  RFC 9964, alone or beside other keys in one chain. Each parameter set is
  permitted by name in `VerifyOptions.algorithms`. The default is `Ed25519`
  only, so behavior is unchanged until a parameter set is listed. The
  `ml-dsa` crate has not had an independent audit.

- **YAML template constraints and per-run narrowing.** Templates accept native
  `subset`, `all`, and bounded `not` forms. Repeatable `tenuo warrant issue
  --set tool.argument=value` and `WarrantTemplate.narrow(...)` pin declared,
  bounded arguments to exact strings only when core attenuation proves the
  narrowing. Optional presence rules and approval gates remain unchanged.

### Changed

- **Specific denial reasons.** A constraint denial now says which rule the value broke, for example
  "value is above the allowed maximum", "value is not one of the allowed
  values" or "value is the wrong type", instead of "value does not match
  constraint". The reason still names neither the value nor the warrant's
  limits. Code that matched the old text should match on the violation kind
  (`constraint_mismatch`) instead. The authorizer's `x-tenuo-deny-reason`
  header puts the reason in parentheses rather than after "exceeds".
- **Readable `@guard` denials in Python.** The message no longer prints an
  `Expected: <see warrant>` placeholder or repeats the reason, and the
  Explorer link follows a full sentence. Structured details from `to_dict()`
  still carry the reason.
- **Temporal 1.36–1.38.** `tenuo.temporal` unwraps Nexus `RawValue` inputs,
  accepts both `temporal_operation` handler shapes, and reports the Tenuo
  version in worker heartbeats.
- **Release artifacts.** The `tenuo` CLI ships beside the authorizer binaries
  on five platforms, container images carry an SBOM and provenance and are
  mirrored to GHCR, PyPI uploads use Trusted Publishing with attestations, and
  unqualified npm installs follow the `beta` channel until a stable release.

### Added

- **MCP Tasks (SEP-2663).** A task is bound to the warrant that created it.
  `tasks/get`, `tasks/update` and `tasks/cancel` must present that warrant,
  held by the same key, with a PoP over the method name and the request
  params. Unknown tasks and other callers' tasks get the same denial.
  - Core: `task_binding::verify_task_request` and `TaskBinding`, exposed to
    Python as `tenuo_core.verify_task_request` and `tenuo_core.TaskBinding`.
  - `TenuoMiddleware` binds tasks and guards `tasks/*` on FastMCP 4 with
    `fastmcp-tasks`. It takes a `task_bindings=` store for multi-process
    servers. FastMCP 3 serves its tasks protocol outside middleware, so it
    is not covered.
  - `MCPVerifier.verify_task_request` audits and receipts each decision like
    a tool call, with the method as the tool name.
  - `SecureMCPClient(tasks=True)` (MCP SDK 2.x) negotiates the 2026-07-28
    protocol, polls tasked calls to their result, and adds `call_tool_task`,
    which returns a `TenuoTask` handle that signs each request.
  See [Long-Running Tasks](docs/mcp.md#long-running-tasks).

### Fixed

- **Dependencies:** serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659); TypeScript test overrides to cross-spawn 7.1.1
  (GHSA-w3gc-668g-rf8f) and minimatch 11.0.10 (GHSA-3924-r96c-gp9w).

## [0.3.10] - 2026-12-04

### Upgrade notes

- **HTTP authorizer start-up:** an authorizer connected to a control plane is
  not ready until it has fetched the signed revocation list, which it does
  right after registering. Use `/ready` as the readiness probe, as the chart
  and the shipped manifests do. If the control plane is unreachable when a pod
  starts, the pod stays not ready; `TENUO_REVOCATION_STARTUP_GRACE=60` restores
  the earlier behaviour.

### Added
- **Local workspace in the `tenuo` command.** `tenuo init --dev` creates `~/.tenuo` with separate issuer, agent and approver keys, trusted issuers and a signed revocation list. `tenuo key`, `trust`, `revocations`, `template` and `warrant` manage it, and `tenuo doctor` checks it. See `docs/local-cli.md`.
- **YAML warrant templates.** `tenuo.WarrantTemplate` and `tenuo template` describe tools, argument limits, lifetime and approval gates in a file; `tenuo warrant issue` signs a warrant from one.
- **`TenuoTool.local`, `SecureMCPClient.local` and `MCPVerifier.local`** load the warrant, key, trust and revocations from the workspace before each call.
- **`tenuo discover` drafts a YAML warrant template** from recorded calls, ready for `tenuo warrant issue`.
- **Optional arguments in Python.** `capability(tool, ..., _optional=["name"])` lets a call leave an argument out while still constraining it when supplied. Templates write it as `{optional: <constraint>}`, `tenuo discover` marks arguments that some recorded calls left out, and `warrant show`, `review` and `reissue` keep it.

- **HTTP authorizer events carry a version 1 receipt.** Each decision made
  over a presented warrant chain is uploaded with `receipt_cbor_b64`: a signed
  `tenuo::receipt::Receipt`, the format the SDKs already produce. It signs the
  request hash, the holder's proof of possession, the request ID, the refusal
  code and commitments to the revocation list and trusted roots in force, and
  links to the authorizer's previous receipt. The event's own signature is
  unchanged. Rust: `AuthorizationEvent::with_receipt_evidence`,
  `ReceiptEvidence`, `ReceiptTrustCache` and `receipt::denial_follows_pop`.
- **`tenuo warrant check` and `tenuo warrant revoke`.** `check` says whether a warrant allows one tool call, without running it, and reports when the call would need an approval. `revoke` adds a warrant to the signed revocation list by file, base64 or ID. The `warrant` commands take the warrant as a path or as base64, without `--file`.

### Changed
- **Authorizer receipts name the call.** The receipt signature now also covers
  the request ID and, for the HTTP authorizer, the request hash: the SHA-256
  over the warrant, the tool, the arguments that were checked and the holder
  that approvals already use. The event carries the hash as `request_hash` and
  the canonical argument bytes as `request_args_cbor`, and
  `tenuo::approval::request_hash_from_args_cbor` recomputes the hash from them.
  The added fields are keys `"7"` and `"8"` of the signed payload; verify a
  receipt against the `signing_payload` bytes it carries, as before. Rust:
  `AuthorizationEvent` has two new public fields and `bind_request`.
- **`tenuo init` creates the workspace.** It no longer writes `TENUO_ROOT_KEY` to `.env` or generates `tenuo_config.py`.
- **One set of warrant commands.** `tenuo decode` is now `tenuo warrant show` and `tenuo validate` is now `tenuo warrant check`; the older spellings still run and say so. Their output is the YAML or `--json` of the workspace commands, and a refused call exits 3 instead of 1. `tenuo warrant verify` names why a warrant is not valid.

- **Exact numbers and booleans in templates.** `count: 5` and `dry_run: true` pin that value; lists may mix strings, numbers and `true`/`false`. Template files read only plain decimal numbers and `true`/`false` as typed values, so `NO`, `0123` and `2026-01-01` stay strings. Template errors name the tool and argument, and invalid YAML names the line.
- **`tenuo discover` writes a warrant template by default.** `--format python` and `--format yaml` still select the older outputs. One recorded number or boolean is pinned exactly instead of written as a range.
- **`--home` and `--json` are accepted before the command** as well as after it.
- **Clearer refusals.** A delegation request that asks for more than its parent says what it widened. `tenuo warrant verify` and `tenuo warrant check` report a workspace with no revocation list as an error, not as a fault of the warrant. `tenuo warrant show` no longer prints empty approval gates for a warrant that carries gates for tools it does not name, such as a wildcard warrant.

### Removed
- **`tenuo mint`, `tenuo constrain` and `tenuo helper`.** Issue from a YAML template with `tenuo warrant issue`; `tenuo template new` and `tenuo discover` write a starting template. `tenuo.cli` no longer has `verify_warrant`, `inspect_warrant`, `mint_warrant`, `print_rich_warrant` or `parse_kv_args`.

- **Verification applies the depth ceiling.** Decoding and chain verification now reject a warrant whose `depth` is above 64. The builders refuse it at issuance, and issuing an execution warrant from an issuer warrant now applies the same limit. Warrants issued with the SDK stay within it. A warrant built by other code with a `depth` above 64 no longer decodes or verifies.
- **Protocol documents match the implementation.** `docs/spec/protocol-spec-v1.md` (Rev 5) and `docs/spec/wire-format-v1.md` (Rev 7) now give the signed message for proof-of-possession, approvals and revocation objects, the value shapes the encoder writes, the `*` tool entry, argument matching and approval gates. No wire bytes changed. In `docs/spec/test-vectors.md` (Rev 4), vectors A.6, A.16, A.20.1, A.22.b and A.24 have new values and A.9.2 uses type ID 200; an implementation that checks those vectors needs the new values.

### Fixed

- **FastAPI dependency compatibility.** The `fastapi` extra constrains OpenTelemetry API below 1.46 until FastAPI supports its keyword-only logging API, preventing request handling from failing before authorization.

- **Receipts from the Rust SDK guard name the tool as the other SDKs do.**
  The receipt action is the tool name, without a `tool:` prefix, so
  `tenuo receipt verify --args` can check the request hash and the proof of
  possession. Receipts already written keep the older form.
- **`tenuo` command, first run.** Plain `tenuo init` prints the commands that
  add keys and trust. A missing workspace, key or revocation list is reported
  with the command that creates it. `tenuo warrant issue` no longer keeps a warrant in
  the store when writing `--out` fails. `tenuo doctor` reports workspace keys
  and no longer prints part of a signing key from the environment.
- **Receipts from the workspace adapters.** A call refused because its warrant was revoked or expired mid-run, and a call held with no one to approve it, now leave a receipt in `TenuoTool.local` and `SecureMCPClient.local`, as they do at the gateway.
- **LangChain audit events** carry the warrant ID in `warrant_id` instead of the bound warrant's text.
- **`tenuo discover`** reports a missing or unreadable input and an unwritable output as an error instead of a traceback.
- **`tenuo` command messages.** Writing over an existing file names that file. An empty path and a path under an unknown user's home are reported as such.
- **`tenuo receipt`.** `verify` reads one line of a receipts file, and `--root`
  and `--authorizer` take a key as hex, base64 or a `.pub` file. Unreadable
  input raises the new `tenuo.exceptions.InvalidReceipt`.
- **Python token budgets:** a lease service without the acquire route can
  answer 403 as well as 404. The refusal for a 403 now also says to upgrade
  the lease service, as the one for a 404 does.

### Security
- **FastAPI applications keep separate trust configuration.** Configuring another app or mounted sub-app no longer replaces a configured app's trusted issuers, runtime, receipt destination, or error-detail policy. Requests without app-local configuration retain the legacy fallback.
- **TypeScript optional defaults are verified.** Hosts can declare handler defaults for omitted optional arguments; verification checks them against warrant constraints and host ceilings while preserving signed arguments for proof of possession, approvals, and receipts.
- **Test dependencies:** update TypeScript overrides to minimatch 11.0.8 (GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4) and cross-spawn 7.1.0 (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh); the Microsoft Agent Framework compatibility lane uses pytest 9.0.3 for GHSA-6w46-j5rx-g56g.

- **Delegation checks are stricter for URL paths, large integers in ranges and
  the depth an issuer warrant allows.** The builder and the verifier apply the
  same rules. A URL path with no wildcard narrows only to itself. A `Range`
  compares an integer argument exactly, including above 2^53. A warrant issued
  under an issuer warrant has a `max_depth` no greater than that warrant's
  `max_issue_depth`, and a child issuer warrant keeps or lowers the limit.
  Chains that follow these rules verify as before.
- **HTTP authorizer:** a request whose checked fields have no single value is
  refused with 400 and `ambiguous_request`: a JSON body that repeats a key, or
  a query parameter or header that a route reads and the request gives more
  than once. Behind Envoy, set `encode_raw_headers: true` when a route reads a
  header, so a repeated header reaches the authorizer as it reaches the
  backend; the shipped Envoy configurations now do.
- **TypeScript:** a null argument is checked under its name like any other
  value, and a null inside a list is checked in its place. A call that sent an
  argument the warrant does not name as `null` was accepted before and is
  refused now: name the argument in `allow`, or leave it out of the call.
- **Python adapters check a tool's default for an optional argument.** When a
  call leaves out an argument the warrant marks optional and the tool has its
  own default for it, that default is checked against the argument's
  constraint, and the call is refused when it does not fit. This covers FastAPI
  query parameters, FastMCP, the MCP client, A2A skills and their own
  constraints, Temporal activities, AutoGen, LangChain, LangGraph, CrewAI,
  OpenAI and Google ADK; `@guard` already checked every default. A default of
  `None` counts as left out.
- **HTTP authorizer waits for its first revocation list.** With a control
  plane and a trusted root configured, requests are refused with
  `revocation_unavailable` until a signed revocation list has been accepted,
  and `/ready` answers 503 until then. Earlier releases decided requests
  without a list for the first 60 seconds. `--revocation-startup-grace`
  (`TENUO_REVOCATION_STARTUP_GRACE`, seconds, default 0, at most 300) sets that
  time.
- **`tenuo-control`** does not print an enrollment token given in
  `TENUO_ENROLLMENT_TOKEN`, and release builds require that variable. The
  Kubernetes manifest reads it from the `tenuo-enrollment-token` secret.
- Updated `curve25519-dalek` to 5.1.0 (RUSTSEC-2026-0620). The advisory
  concerns the AVX-512 backend, which Tenuo's builds do not enable.

## [0.3.9] - 2026-11-27

### Upgrade notes

- **Remote token-budget leases:** the HTTP lease adapter requires an issuer
  that supports `POST /v1/triggers/{id}/acquire`. Upgrade the lease service
  before upgrading its SDK clients from 0.3.8. An incompatible service
  returns 404 or 403, and model calls fail closed with `lease_unavailable`.
  Local token budgets and custom `LeaseSource` implementations are unaffected.
- TypeScript packages remain prereleases (`0.3.9-beta.0`) on the `beta` npm
  channel. Rust users of `tenuo::aat` must apply the source migration below.

### Breaking

- **`tenuo::aat`: a trust anchor's key and the verified holder key are a
  `VerifyingKey`.** `TrustAnchor.key` and `Verified.holder` were the Ed25519
  `PublicKey`. Build an anchor with `key: public_key.into()`, and read an
  Ed25519 holder with `verified.holder.as_ed25519()`. `VerifyOptions` gains
  the field `algorithms`. `VerifyOptions` and `Verified` are now
  `#[non_exhaustive]`: build options with `VerifyOptions::new` and set
  fields on the value.

### Added

- **Python: OAuth adapter (`tenuo[oauth]`).** A caller with a token from your
  identity provider names an approved task and gets a warrant for that task,
  bound to its holder key. A `Trust` says whose tokens are accepted (issuer,
  audience, claim layout, required claim values), with presets for Keycloak,
  RFC 9068, GitHub Actions and Microsoft Entra ID, each tested against the
  real provider in CI.
  The endpoint accepts a compact JSON request or an OAuth 2.0 Token Exchange
  (RFC 8693) request. A recipe adds warrant checks to an Envoy gateway that
  already validates Keycloak tokens. See [the guide](docs/oauth.md).
- **Python: OAuth first run.** `examples/oauth/quickstart.py` runs the whole
  flow in one file with no Docker and no identity provider. When a token is
  not accepted, the issuer's log and `OAuthError.reason` now say which check
  failed (audience, client, preset, scope, key URL); the caller is still told
  the same thing every time. A task that is not granted is logged with the
  reason, and a token-exchange request names a parameter it does not support.
- **Python: issuance hardening.** A task ID must be printable text, and a
  timestamp or task of the wrong JSON type is answered 400 instead of 403, on
  the OAuth and SPIFFE HTTP endpoints alike. Request JSON refuses numbers
  longer than 64 characters. RSA keys over 8192 bits or with a public exponent
  above 2^32 are passed over when OAuth and JWT-SVID key sets are read.
  Identity claims must be printable text. The Entra ID preset refuses tokens
  issued for a signed-in user.
- **Python: one issuance core.** The SPIFFE JWT-SVID and forwarded-identity
  endpoints and the OAuth endpoint share holder-proof checking, proof memory,
  policy and audit handling. `SpiffeWarrantIssuer(proof_store=)` accepts a
  `SQLiteProofStore` so issuer processes on one host share proof memory. The
  SPIFFE HTTP endpoints now answer 400 for a JSON body with a duplicated
  member.

- **Python: token budgets per period.** `llm_capability(total_tokens=N,
  period="day", timezone=...)` signs an allowance that starts again each hour,
  day, week or month. The meter counts per warrant and period and the warrant
  check verifies the period it counted by. See
  [token budgets](docs/token-budgets.md#a-budget-per-period).

- **`tenuo::aat`: verify ES256 signatures** (Rust, behind the new `aat-es256`
  feature, which adds the `p256` crate). A trust anchor, a holder's `cnf.jwk`
  and a PoP JWT may use a P-256 key, alone or beside Ed25519 keys in one
  chain. An enforcement point permits algorithms by name in
  `VerifyOptions.algorithms`, applied to every token and to the PoP JWT. The
  default is `Ed25519` only, so behavior is unchanged until ES256 is
  listed.

- **Python SPIFFE: the mutual-TLS issuer stays reachable when its connection
  places are contested.** At the limit, a new connection takes the place of
  the peer that has waited longest without completing a handshake, and one
  SPIFFE ID holds at most a quarter of the places
  (`SpiffeIssuerServer(max_per_identity=)`).
- Python SPIFFE adapter (`tenuo[spiffe]`): authenticate X.509-SVID peers over
  mTLS, verify a separate Tenuo holder key, and issue task-scoped warrants under
  explicit application policy. Includes an asyncio issuance endpoint
  (`SpiffeIssuerServer`) and agent client (`request_warrant`), domain-separated
  holder proofs, per-workload challenge limits, an audit callback, credentials
  taken directly from the SPIRE Workload API (`tenuo[spiffe-workload-api]`) or
  from files, renewal without rebuilding listeners, JWT-SVID authentication
  over HTTPS for deployments where mTLS cannot reach the issuer
  (`tenuo[spiffe-jwt]`, `tenuo.spiffe_jwt`), identity forwarded by a trusted
  mesh proxy in `x-forwarded-client-cert` for agents that have only a sidecar
  (`tenuo.spiffe_forwarded`; checked against Envoy and against Istio with its
  own and with SPIRE's certificates), SPIFFE federation with each trust
  domain bound to its own bundle, SVID-bounded expiry,
  and development-PKI and real-SPIRE demos. See [the SPIFFE guide](docs/spiffe.md).

### Changed

- **Token budgets: retry unanswered remote lease requests (Python).** A lease
  request or a return that gets no answer is sent again
  within `timeout`, and a lease whose answer was lost is the lease the next
  request receives, so a dropped connection no longer leaves a lease charged
  and unused. Leases are now taken through
  `POST /v1/triggers/{id}/acquire`: upgrade the lease service before the SDK. A
  server without that route answers 404 or 403, grants nothing, and calls are
  refused with `lease_unavailable`. See
  [token budgets](docs/token-budgets.md#how-a-period-budget-is-handed-out).

- **Token budgets: a usage report no call could have is not counted
  (Python).** A reply that reports zero tokens, or more than
  `tenuo.budget.MAX_CALL_TOKENS` (a billion) for one call, is treated like a
  reply without usage: the reservation is the charge, and `usage_counts`
  returns `None` for it. Before, a zero count was charged nothing.

### Fixed

- **Python LangGraph:** `state["warrant"]` accepts an encoded WarrantStack or
  root-first list and carries its parents into authorization. Ambiguous
  stack-plus-explicit-chain input is rejected. The 64 KiB pre-decode limit
  applies to direct tokens and every string entry in a chain list.
- **Python CrewAI:** `GuardedCrew.with_issuer()` carries the issuer warrant and
  its parents into every agent guard, so delegated calls verify against the
  trusted root. Issuers accept a WarrantStack, a root-first list, or explicit
  `warrant_chain` parents. `with_trusted_roots()` sets roots for the crew;
  otherwise guards continue to use the global configuration.

## [0.3.8] - 2026-11-24

### Added

- **TypeScript: holder-independent warrant diagnostics.**
  `createTenuo.inspectWarrant()` decodes unverified contents and
  `tenuo.explainWarrant()` reports chain, constraint and approval evidence.
  Possession is always `not_checked`; no authorization verdict or receipt is
  produced. Execution still requires `present()` / `verify()` and PoP.
- **Explorer:** use the same WASM diagnostic operation for single warrants and
  chains, and display requirement statuses instead of claiming authorization.
- Python `Authorizer.set_host_policy(tool, allow)`: a per-tool argument
  ceiling an enforcement point applies on top of any warrant, matching the
  TypeScript SDK's `verify(..., { allow })`. Receipts from a `ReceiptIssuer` or
  `ControlPlaneClient` bound to the authorizer carry the policy digest as
  `policy_definition_hash` (key 11), computed the same way as in TypeScript.
  Tools without a policy behave as before. Policy commitments are captured at
  decision time, including ceiling denials, rather than looked up when signed.
- TypeScript host-policy receipt commitments now use the same normalized
  constraint expressions as Python: normalized path roots, omitted defaults,
  and compiled aliases. Newly issued hashes can differ from earlier SDKs for
  noncanonical expressions; existing signed receipts remain verifiable.
- **`tenuo::aat`: verify Attenuating Agent Tokens in their JWT/JWS encoding**
  (Rust, behind the `aat-jws` feature). `verify_chain` runs the chain
  verification algorithm of `draft-niyikiza-oauth-attenuating-agent-tokens-02`
  Section 8 over a presentation and passes the draft's 229 test vectors on
  verdict and failing step. Issuing and deriving JWS tokens is not included.
- **Token budgets for model calls (Python).** A warrant can carry
  a token budget as a `Range` constraint on an `llm.chat` capability
  (`tenuo.budget.llm_capability`). `tenuo.budget_http.install()` meters the
  model calls of every `httpx` / `httpx2` client in the process against the
  warrant in scope, and `metered_client()` does the same for one client. Calls
  are authorized before they are sent, output caps are lowered to what is
  left, and reported usage is counted per warrant and per presented parent.
  See [Token Budgets](docs/token-budgets.md).
- **Token budgets with Tenuo Cloud (Python).** With a control plane connected,
  the token meter reports each model call's usage as an authorization event.
  `tenuo.budget_lease` (experimental) spends a budget kept by the issuer for a
  day, week or month: `install(lease=LeasedBudget(CloudLeases(trigger_id)))`
  takes short-lived warrants for a slice of the budget and returns each with
  what it used.

### Changed

- **Token budgets: setup problems are no longer reported as a spent budget.**
  Under a period budget, a call refused because no lease could be taken (a
  wrong trigger id or API key, a paused trigger, Tenuo Cloud unreachable) now
  carries `lease_unavailable` and says which; `token_budget_exceeded` is kept
  for a budget that is spent.
- **Delegation accepts two more ways to narrow a tool's arguments.** A child
  may constrain an argument its parent admits without declaring it (the parent
  is empty or sets `allow_unknown`). A child that admits no undeclared
  arguments may leave out one the parent marks optional, and then refuses it.
  Chains valid before remain valid. Upgrade verifiers before issuing chains
  that use either form; older verifiers reject them.

### Fixed

- Python `Warrant.explain()` and `inspect()` show argument constraints.
- Add MCP tool-boundary conformance coverage for dash-prefixed positional
  arguments and structured argument validation.
- Python token metering streams exempt uploads and releases abandoned plans
  without relying on a running event loop.
- Release automation verifies digest-named Helm archives.
- Python `MintBuilder.max_depth()` and the native issuance APIs accept a
  delegation ceiling, allowing Explorer-generated code to preserve the preview.
- Explorer/WASM builder rejects malformed, ambiguous, or unsupported constraints
  instead of silently dropping restrictions, honors maximum delegation depth,
  and rejects invalid supplied keys. Dry-run checks still verify expiry.
- Explorer clears stale previews and verification results after edits and
  provides signed allow/deny/tampered receipt samples.

- **WASM:** the dry-run mode of `check_chain_access` now runs full chain
  verification (expiry and narrowing between links) before the policy check.
- **WASM:** `verify_approval_set` counts an approver only after its envelope
  verifies, so an invalid envelope cannot displace a valid one from the same
  key.
- **`tenuo mcp gateway`** puts Tenuo in front of an MCP server you don't change. It
  verifies every tool call against trusted roots, forwards the allowed ones, and can
  append a signed receipt for each decision to a file (`--receipts`). Python:
  `tenuo.mcp.gateway.create_gateway`. With `--home` it reads trusted issuers and
  revocations from the local workspace on every call.

## [0.3.7] - 2026-11-11

### Security

- **Delegation checks are stricter for the `*` tool entry, issuer
  `constraint_bounds` and clearance.** The builder and the verifier now apply
  the same rules to all three. A child's `*` entry must stay within what the
  parent allows for every tool the child does not name. Chains that follow
  these rules verify as before.

### Changed

- Warrants using optional argument metadata require compatible verifiers.
  Upgrade receivers before issuing these warrants. Strict older decoders reject
  the metadata; older permissive decoders treat the arguments as required.
- Update the Rust core lockfile to `serde_json` 1.0.154 and `smallvec` 1.16.5,
  and npm release tooling `semver` to 7.8.6.

- **Upgrade note.** `Annotated` constraint checks and the A2A server no longer
  convert an argument to a string before comparing it with `Exact` or `OneOf`.
  A policy that wrote a number as a string, such as `Exact("8080")` or
  `OneOf(["1", "2"])`, no longer matches the integer argument and the call is
  denied. Write the typed literal instead: `Exact(8080)`, `OneOf([1, 2])`.
  Warrant authorization already compared typed values and is unchanged.
- A2A grants keep the JSON types of `OneOf` and `NotOneOf` values instead of
  converting them to strings.
- `Exact`, `OneOf`, and `NotOneOf` reject `bytes` and `bytearray` literals.

### Fixed

- Temporal Vault, AWS, and GCP key resolvers read warm caches synchronously
  inside the workflow sandbox. Explicit host-side preload and refresh APIs
  support cache renewal; missing or expired workflow keys fail closed.

- Python `Exact`, `OneOf`, and `NotOneOf` preserve typed literals, including
  numbers, booleans, null, lists, and objects. Their convenience checks use the
  same core semantics as `satisfies`, and literal delegation shorthand works
  for non-string values.
- Scoped `grant()` and `preview()` use native constraint containment instead
  of Python string and set heuristics, preserving typed and quoted literals.

### Added

- Python grant and native attenuation builders expose `add_approvers()` and
  `raise_min_approvals()`, using the existing monotone Rust operations.

- **Optional arguments in the Rust constraint engine.**
  `ConstraintSet::insert_optional` allows omission while enforcing the value
  constraint whenever the argument is supplied. Diagnostics, signed CBOR warrants,
  and attenuation preserve the presence rule; required arguments cannot become
  optional during delegation. Required-only encodings remain unchanged.
  Python and TypeScript receivers preserve supplied optional values, including
  nulls, across execution policies and issuer constraint bounds. Unknown
  constraint types and unavailable CEL evaluators fail closed
  even on omission.
  Making an argument required cannot bypass an unsupported optional parent
  predicate during delegation or signed-chain verification.

- An opt-in release notification workflow for downstream integration update
  PRs, with immutable release validation and repository-scoped App tokens.
- Python `validate_attenuation(parent, child)` checks cross-type constraint
  narrowing through the existing Rust core and raises its typed exceptions.
  Constraint instance methods use the same generic rules. This preflight
  checks the constraint relationship; grants and authorization still perform
  full warrant verification.

- Releases publish the authorizer Helm chart to GHCR as OCI, verify public
  digest-based pulls and packaged rendering, and attach the immutable chart
  reference. A chart-only workflow supports retries without overwriting versions.

## [0.3.6] - 2026-11-09

### Added

- **Single-use approvals (opt-in).** `tenuo.enable_approval_consumption()` or
  `enforce_tool_call(consumption_store=...)` lets each approval authorize one
  call, with reserve / commit / release and a pluggable backend. Approved calls
  expose a stable `idempotency_key` (`tenuo.current_idempotency_key()` in the
  tool, `SecurityContext.idempotency_key` in FastAPI,
  `tenuo.openai.idempotency_key_for(tool_call)` for guarded OpenAI responses)
  for downstream deduplication. Core: `VerifiedApproval.nonce` and
  `ChainVerificationResult.idempotency_key()`.

### Security

- **Google ADK supports trusted per-call warrant resolution.** Guards, builders,
  and plugins accept a `warrant_resolver` that bypasses mutable session state.
  Resolver failures or missing warrants deny the call even with local allow
  rules, and static warrants cannot be combined with a resolver. Session-state
  warrant lookup warns once. Plugins reject agents with a `code_executor`
  unless explicitly opted into execution confined outside tool callbacks.

- **Inbound PoP replay protection uses atomic nonce admission.** FastAPI and
  A2A honor configured nonce stores after signature and authority verification.
  Repeated FastAPI guards share admission within one request. Approval and JTI
  admission failures release only their own reservations, including a nonce
  insertion whose backend reply was lost. Failed cleanup remains fail-closed.
  Shared namespaces enforce immutable retention, PoP bucket size, and clock-skew
  settings. New stores retain nonces for 210 seconds, including a 60-second
  clock budget. A2A replay denials preserve signed receipts, audit evidence,
  and observe-mode behavior without duplicate HTTP control-plane events.

- **Negated constraints reject unrelated value kinds.** `Not` and `NotOneOf`
  judge only kinds covered by their inner rules or exclusion entries. Negating
  a string rule cannot admit a list, and negating a numeric rule cannot admit
  a numeric string. NaN and infinities are rejected. Composite branches inside
  `Not` must all evaluate successfully, so short-circuiting cannot hide parser,
  unsupported-feature, or evaluation errors. Approval gates containing negation
  check every argument and branch; approvals cannot override these errors.
  Delegation preserves accepted kinds, fallible rules, and ordered alternatives
  whose evaluation can fail. Positive-only gates retain their ordered behavior.
  Python and the rebuilt TypeScript WASM use the same core semantics.

- **An integral number matches the same way however it is spelled.**
  `ConstraintValue` compared `Integer(1000)` and `Float(1000.0)` as different
  values, and argument extraction and the Python binding yield `Float` for
  `1000.0`. A caller could therefore send `1000.0` to slip past an approval
  gate, `NotOneOf`, `Not`, or a CEL `!=`/`in` check written against `1000`,
  or send `1000` past one written against `1000.0`. Value equality is now
  numeric across `Integer` and `Float`; extraction and CEL fold an integral
  float to an integer, the rule the signed argument map already uses.
  CEL equality and list membership compare numeric values exactly, including
  decimal literals and computed doubles, without rounding large integers or
  changing literal arithmetic.
  Published Rust and Python `tenuo` versions through 0.3.5 are affected.
  ([GHSA-7rpx-gxpc-f3m5](https://github.com/tenuo-ai/tenuo/security/advisories/GHSA-7rpx-gxpc-f3m5))

- **URL constraints reject text that different clients can interpret differently.**
  `UrlSafe` and `UrlPattern` reject backslashes, whitespace and ASCII controls,
  missing or extra authority slashes, and repeated `@` characters in the
  authority. A permitted final hostname can no longer hide ambiguous userinfo.
  Ordinary URLs, a single userinfo separator, and `@` in a path or query remain
  supported. These checks apply in every SDK using the Rust core.
- **TypeScript dependencies include the advisory remediations merged since
  0.3.5.** Updated transitive HTTP, URL, glob, and build-tool dependencies are
  pinned in the workspace lockfile.

### Fixed

- **Authorization uses the arguments the handler receives.** FastAPI binds
  positional, keyword, default, and variadic arguments from the handler's
  signature. Temporal activity and workflow checks bind named arguments and
  defaults consistently and reject ambiguous or conflicting signed inputs.
- **Adapters preserve tool-schema JSON types.** Numeric strings, booleans,
  arrays, and objects cannot be coerced into a different authorized type.
  Checks cover supported schema alternatives, defaults, and discovered MCP
  tools, with bounded validation work and local schema references only.
- **A2A verifies the complete delegation chain before replay admission.**
  Every link respects issuer trust, revocation, depth, and holder identity;
  DID key matching uses canonical Ed25519 key material.
- **CrewAI and OpenAI preserve execution policy.** CrewAI rejects adapter
  agents whose execution bypasses its tool hooks. OpenAI specialist handoffs
  retain restrictive policies, and guarded tools require constrained arguments
  in synchronous and asynchronous calls.
- **CEL attenuation compares parsed expressions.** Whitespace differences in
  equivalent policies no longer prevent attenuation; different expressions
  remain subject to the existing conservative attenuation rules.
- **Delegated Python warrants retain their chain.** `grant()` installs the
  parent chain in its scope, and outbound authorization headers carry the
  parents needed by a verifier that trusts only the root issuer.
- **LangChain and LangGraph fail closed at execution boundaries.** Classic
  agent helpers use `langchain_classic.AgentExecutor` on LangChain 1.x and
  refuse agents they cannot rebuild around guarded tools. `create_agent`
  users should use `TenuoMiddleware`. `guard_node` verifies trusted roots,
  revocation, expiry, holder, and delegation before running the node.
  `required_tools` checks capabilities without inventing empty call arguments,
  and `TenuoToolNode` resolves the default control plane before creating hooks.
- **CrewAI guards survive asynchronous execution and cancellation.** Tool
  hook failures deny execution, async Flow guards stay installed until their
  workers finish, and concurrent or orphaned worker contexts retain their
  own policy. Direct authorization preserves typed denials and receipts.
- **Google ADK enforces constrained arguments and agent scope.** Tier 1 checks
  require constrained arguments, validate underscore-prefixed inputs, and
  apply wildcard constraints only to their own argument. `TenuoGuard` checks
  `ScopedWarrant` scope even without the plugin; scoped warrants can be copied
  through session state. Approval denials return structured authorization
  errors with signed denial receipts. Audit timestamps and skill hints are
  corrected.
- **Observe mode preserves denial evidence.** Calls that observe mode permits
  retain the decision, arguments, and approval metadata from the underlying
  verification, including replay and cancellation paths.
- **Python reports the package version in `tenuo.__version__`.** The release
  version check now validates it against both Rust and Python manifests.
- **Versioned Docker tags stay immutable.** Main builds publish rolling and
  commit tags without replacing released images. The crates.io release job
  uses the locked dependency graph and the larger test stack required by
  optimized wire-format tests.

### Documentation

- Added scoped OpenAI specialist handoffs and a protected AutoGen
  `RoundRobinGroupChat` example.
- Approval examples check enforcement results and explain delegation.
  MCP guidance explains that a warrant does not bind a destination server
  unless the application explicitly constrains that destination.
- Updated live error-message links and coordinated deployment examples.

### Upgrade notes

- Upgrade negated-policy enforcement points together. Values of unrelated
  kinds and non-finite numbers now fail negated constraints. Keep conditional
  CEL error guards inside the CEL expression; an outer composite under `Not`
  no longer short-circuits away a parsing or evaluation error.
- Custom Python nonce backends must expose immutable `retention_seconds`,
  `pop_window_secs`, and `max_clock_skew_seconds`, atomic `check_and_record`,
  and owner-aware `reserve` / conditional `release`. Custom stores must accept
  `min_ttl_seconds`. Configure shared namespaces before serving and retain
  entries for the longest verifier validity interval plus the declared clock
  budget. Wall-clock expiry backends need extra TTL padding to preserve the
  elapsed-time floor. Keep actual clocks within the configured bound.
- Prefer Google ADK `warrant_resolver` over model-writable session state.
  Static warrants cannot be combined with a resolver, and a missing result
  denies the call even with local allow rules. Plugins reject code executors
  unless `allow_code_execution=True` explicitly accepts execution confined by
  other means.
- Upgrade numeric-policy enforcement points together. Integral numeric values
  now compare by value across integer and floating-point spellings, including
  deny rules, approval gates, and CEL equality and membership.
- The `langgraph` extra requires `langgraph>=1.0` and
  `langgraph-prebuilt>=1.0.2` on Python 3.10+. Classic agent helpers cannot
  protect `create_agent` graphs; use `TenuoMiddleware` for those graphs.
- Single-use approvals remain opt-in. The default store is per process;
  replicas need a shared backend with atomic reservation and owner checks.
  Hosts should pass the idempotency key to the effect-performing system and
  reconcile uncertain outcomes before releasing a reservation. Verification
  in Rust remains stateless, and warrant and approval wire formats are unchanged.
- TypeScript packages remain on the npm `beta` channel at `0.3.6-beta.0`.
  `@tenuo/mcp` requires `@tenuo/core >=0.3.6-beta.0 <0.3.7`.

## [0.3.5] - 2026-10-30

### Security

- **The filesystem jail requires the stored spelling of every path component.**
  On a case-insensitive volume, a cold lookup could make the kernel report the
  attacker's case-folded or 8.3 alias rather than the stored name. That let an
  alias of a path denied by a case-sensitive constraint pass the post-open
  identity check, including for `write_truncate`. The jail now lists every
  component byte for byte and verifies that the opened descriptor is the
  stored entry before returning or truncating it. The opt-in `filesystem`
  feature in Rust `tenuo` 0.3.3 and 0.3.4 is affected.
  ([GHSA-42gf-5647-7wg3](https://github.com/tenuo-ai/tenuo/security/advisories/GHSA-42gf-5647-7wg3))

- **TypeScript replay protection keys on verified signature bytes.**
  `nonceStore` previously received the proof-of-possession signature exactly
  as spelled on the wire. Re-encoding an already accepted signature with
  whitespace, different Base64 padding, or the URL-safe alphabet produced a
  new store key while verifying as the same proof. `@tenuo/core` now gives
  built-in and custom stores `tenuo-pop-v1:<lowercase signature hex>`, so every
  equivalent encoding is one consumed token. Published `@tenuo/core` and
  `@tenuo/mcp` versions through 0.3.4-beta.0 are affected.
  ([GHSA-7qmv-9rg5-mvq2](https://github.com/tenuo-ai/tenuo/security/advisories/GHSA-7qmv-9rg5-mvq2))

### Upgrade notes

- Custom TypeScript `NonceStore` implementations now receive a namespaced,
  canonical replay key instead of the raw Base64 PoP signature. Stores should
  treat the key as opaque; implementations that parse the old value must be
  updated.

## [0.3.4] - 2026-10-30

### Added

- **FastAPI `configure_tenuo(strict=True)` now does something.** It was
  accepted since v0.1.0-beta.1 but never read. The app now refuses to start
  while any route lacks a `TenuoGuard`, listing each one. `exempt=` names
  public paths; only FastAPI's built-in docs handlers are implicitly exempt,
  not application routes at the same URLs. Checks include routes registered
  by startup hooks. `error_handler`, also never called before, now receives
  each `TenuoError` and can return the response. Sync error handlers run in
  the framework's thread pool; async handlers are awaited. Strict validation
  requires ASGI lifespan/startup to be enabled.

- **`tenuo.process`: run the command the warrant authorized.** `run` checks a
  structured call (`subcommand`, `flags`, `paths`, `cwd`, with `cwd` and
  `paths` resolved with `realpath`) against the warrant and executes those
  exact values as argv, without a shell and with a fixed environment.
  `Subpath` now also validates lists of paths (`paths=Subpath("/workspace")`)
  and can attenuate to a narrower `Subpath` or `Subset`. `run_command` does the
  same for tools that take one command string. The `GIT` profile stops
  repository config and `.gitattributes` from running programs on `status`,
  `diff`, and `log`; Git 2.41+ is required. Command strings use the core
  tokenizer's returned tokens, and trusted executor profiles pin binary
  resolution and copy their environment and safety flags. POSIX only.
  SHA-1/SHA-256 Git repositories are supported; signed approvals can be passed
  to both execution entry points and must cover the exact resolved arguments.
- **Pydantic activity arguments on Temporal.** Pydantic models (v1 and v2),
  dataclasses, dictionaries, and lists are signed by PoP as typed,
  JSON-compatible values. The signed representation matches Temporal's default
  Pydantic converter, including serialization aliases, and rejects lossy custom
  serialization filters, alias collisions, unordered collections, out-of-range
  integers, bare bytes, and converter-dependent nested values or dictionary
  keys.
  `tenuo.temporal.framework_args("tool_ctx")` declares a framework-owned
  argument as an any-value constraint so it remains signed and recorded in
  receipts.

### Upgrade notes

Check these before upgrading:

- **A delegated warrant that asks to outlive its parent is rejected.**
  Requesting a TTL longer than the parent's remaining lifetime used to be
  silently shortened to the parent's expiry; it now fails with
  `MonotonicityViolation` so the caller learns it asked for more than it got.
  Omit the TTL to inherit the parent's expiry, or request no more than
  `parent.ttl_remaining`.
- **Approval expiry is strict.** Clock tolerance used to extend an approval
  past its `expires_at` (by 30s by default). Approvals now expire exactly when
  their approver said, as warrants already do at authorization. The tolerance
  still covers an approval dated slightly in the future. The `clock_tolerance_secs`
  argument of `verify_approvals` now applies to `approved_at` only.
- **`mode="audit"` and `mode="permissive"` now stop blocking.** The shared
  enforcement path ignored them, so calls were still enforced. Both are now
  aliases of `mode="observe"`, which runs the full check, logs each call it
  would deny, and lets it run, in every integration. If you set either,
  including through `TENUO_MODE`, set `enforce` to keep blocking.
  `auto_protect()` changes the mode of an existing configuration only when
  `mode` is passed.

### Fixed

- **CrewAI hooks block every call they cannot authorize.** CrewAI runs the
  tool when a `before_tool_call` hook raises, so a refused approval, a missing
  `on_approval` handler, an approval that failed to verify, or an unexpected
  error let the call through. The hook now returns `False` for all of them,
  and approval failures are audited as `DENY` with `APPROVAL_DENIED`,
  `APPROVAL_REQUIRED` or `APPROVAL_VERIFICATION_FAILED`.
  `CrewAIGuard.as_async_hook()` returned a coroutine function that CrewAI
  never awaits, which counted as allow; it now returns the synchronous hook
  and is deprecated. `@guarded_step` on an `async def` Flow step removed the
  guard before the step ran; it now stays registered until the step finishes.
- **CrewAI Tier 1 requires constrained arguments and matches roles
  case-insensitively.** A call that left out a constrained argument ran with
  the tool's default value unchecked; it is now denied, matching the core.
  `role::tool` policy keys match the agent role ignoring case and whitespace,
  so `researcher::search` applies to role `Researcher` instead of falling back
  to the global `search` policy. Two keys for the same role that differ only
  in case raise `CrewAIConfigurationError`.
- **CEL object constraints can test optional fields.** Object-valued arguments
  are now available through the opt-in `tenuo_object()` function, so policies
  can use expressions such as `!has(tenuo_object().approve) ||
  tenuo_object().approve == false`. Existing top-level field bindings and
  list-only `value` semantics are unchanged. Older verifiers fail closed on
  expressions using the new function.

- **`UrlPattern` rejects ambiguous wildcard hosts when authoring.** Patterns
  such as `https://*/*` previously constructed successfully but matched no
  URL. Constructors and human-readable config inputs now reject them with
  guidance to name a host, use `*.example.com`, or use `UrlSafe`. Existing
  signed CBOR warrants remain decodable and continue to deny every URL.

- **Issuer warrants keep their approval settings.** `mint_builder().issuer()`
  silently dropped `approval_gates`, `required_approvers` and
  `min_approvals`. They are now signed into the issuer warrant, and execution
  warrants issued from it inherit the approvers and threshold wherever a gate
  applies, including through issuer-to-issuer delegation and `*` tools.
  Issuance may add approvers (raising the threshold to match) or raise the
  threshold, not remove or dilute them; an unset minimum counts as every
  approver. A gate with no approvers stays unapprovable: delegation and
  issuance cannot name approvers for it. Reported in #1029.

- **FastAPI: `SecureAPIRouter` guards direct and included HTTP routes.**
  `add_api_route()` and plain included routers no longer run without a warrant.
  Nested and inclusion-level guards keep their authority. Lazy additions are
  checked before dispatch, including mounts and plain Starlette routes that
  do not run FastAPI dependencies. Unsupported route types are refused.
- **FastAPI: inferred tool names cannot silently share authority.** Colliding
  path names and ambiguous method groups need an explicit `tool=`. Aliases of
  one route object under different inferred permissions need explicit
  `TenuoGuard` dependencies or distinct routes. Only GET/HEAD automatically
  share inferred read authority; PUT/PATCH retain their shared update name.

- **WASM builders reject malformed Shlex and approval gates.** Invalid command
  lists, unsupported Shlex options, and malformed nested approval constraints
  fail warrant creation instead of being silently omitted. Shlex remains a
  syntax constraint; path authorization uses explicit structured arguments.
  Valid approval-gate display messages are preserved. The legacy delegated
  builder inherits parent approval policy and rejects supplied replacements
  it cannot apply rather than silently ignoring them.

### Security

- **`UrlSafe` judges an address by where it points, not how it is spelled.**
  IP literals are classified against the IANA special-purpose registries:
  `::` is blocked like `0.0.0.0`, 6to4, NAT64 and Teredo addresses are judged
  by the IPv4 address they carry, and `block_private` / `block_reserved` now
  cover RFC 6598 shared space, benchmarking, IPv6 site-local, IPv6 multicast,
  documentation ranges and class E. A fully-qualified host (`localhost.`) is
  the same name as `localhost` for every host policy, including allow and deny
  lists; a host ending in more than one dot is rejected.
  ([GHSA-mxh3-hvjr-h242](https://github.com/tenuo-ai/tenuo/security/advisories/GHSA-mxh3-hvjr-h242))

- **Shlex (type 128) uses one POSIX-quoting tokenizer across every SDK.**
  Quoted and escaped operator characters are literal arguments
  (`ls "foo; bar"`, `echo ";"`, `find . -exec rm {} \;`). A 0.3.2/0.3.3
  verifier still rejects those commands. Words break only at unquoted spaces,
  tabs, and operators (`./ls,evil` is one command name, and `#` is an ordinary
  word character so `ls foo#; rm -rf /` and `ls #; rm` are both rejected). `$`
  and backticks are rejected everywhere in the raw command. Each `allow` entry
  matches the command word literally (`allow=["ls"]` matches `ls` and does not
  match `/usr/bin/ls`, `./ls`, or `/tmp/attacker/ls`), and any command word
  containing `..` is rejected. Because older Rust verifiers accepted any path
  whose basename matched a bare `allow` entry (such as `/tmp/attacker/ls` for
  `allow=["ls"]`), upgrade every enforcement point before relying on literal
  command-word matching. The shared decisions are `tests/vectors/shlex.json`.

### Changed

- **Python `Shlex` is the core class, and explanations come from that
  check.** `DANGEROUS_TOKENS`, `EXPANSION_CHARS`, and `CONTROL_CHARS` are
  gone. `allowed_bins` is the same list as `allow`, not a set. `isinstance`
  checks see the core class. `Shlex.check(command)` returns the decision
  (`allowed`, `reason`, `tokens`, `operators`, `expansion`, `controls`,
  `binary_allowed`). TypeScript `checkShlex(allow, command)` returns the same
  decision.

### Fixed

- **Temporal structured arguments preserve their type in PoP.** Structured
  values were previously signed as JSON text, so an object and a literal string
  containing the same JSON had the same signed form. They now remain objects or
  lists through core canonicalization, and models that could hide fields from
  the signed form fail closed.
- **Python rejects integers outside the core's signed 64-bit argument range.**
  They previously fell through to floating-point conversion, where distinct
  large integers could produce the same PoP input.

- **Warrants have exactly one valid encoding.** The decoder accepted an
  envelope whose signature array header claimed three elements but held two,
  and could accept trailing bytes, so one warrant had several valid byte
  strings. Authority was unaffected (the signature covers the payload), but
  anything that deduplicates, caches or hashes raw tokens could be fooled.
  `decode` and `decode_stack` now reject any input that is not the canonical
  encoding of what it decodes to. Every single-bit change to a warrant is
  now rejected.

- **Constraints reject unknown members when decoded.** A constraint read from
  a warrant ignored members it did not know, so a `Range` bound written under
  another name (`maximum` for `max`) decoded as no bound, and a member added by
  a later version was dropped instead of enforced. Every constraint payload and
  `ConstraintSet` now fails decoding on an unknown member, as the wire format's
  fail-closed rule requires. Warrants written by Tenuo are unaffected.
- **Constraint decoding and CLI JSON authoring are hardened.**
  Constraint arrays reject trailing elements, unknown constraint types preserve
  arbitrary CBOR payload shapes while denying authorization, range bounds must be
  finite, and the CLI rejects malformed shorthand ranges as well as
  unknown, mixed, empty, or incorrectly typed constraint JSON instead of silently
  minting a weaker warrant.
- **Config files and signed payloads reject unknown keys.** Gateway and MCP
  configs, signed approvals, revocation lists and requests, and receipts now
  fail to load on a key they do not define instead of ignoring it. Check
  configs before upgrading: gateway settings that still use the old names
  `chain_header` or `trusted_issuers` must be renamed to `warrant_header` and
  `trusted_roots`.

## [0.3.3] - 2026-10-22

### Upgrade notes

This patch release tightens several checks, and some calls that used to pass
are now denied. Check these before upgrading:

- **`UrlSafe` is stricter (security erratum).** `allow_domains` now applies to
  IP literals too, so `https://8.8.8.8/` is denied unless that IP is listed.
  Patterns are validated and canonicalized. A malformed allow or deny entry
  such as `"*"`, `"https://x"`, `"example.com:443"` or a bare IPv6 address
  makes every check deny, makes an existing delegation chain that carries it
  fail verification, and makes the Python `UrlSafe(...)` constructor raise.
  Look for such entries in warrants you have issued before you upgrade
  verifiers.
- **A2A `require_audience` now defaults to `False`.** Servers built with the
  default rejected every core warrant (they carry no `aud`). If you relied on
  the default for audience binding, set `require_audience=True` or
  `TENUO_A2A_REQUIRE_AUDIENCE=true`.
- **FastAPI clients must sign typed values.** Default path and query
  arguments are typed from the endpoint signature. A client that signs
  `{"limit": "5"}` for `limit: int` now gets `403 invalid_pop`; sign
  `{"limit": 5}`. Warrants with string constraints (`Exact("5")`, `Pattern`)
  on non-string parameters stop matching.
- **OpenAI.** `responses.create(stream=True)` under `guard()` raises
  `CFG_004` instead of returning an unverified stream. Legacy `function_call`
  responses are now checked. `guard_agent()` replaces `TenuoToolGuardrail` in
  `input_guardrails`, which raises `CFG_006`, and needs `openai-agents`
  0.3.3 or later.
- **Temporal.**
  - A missing or wrong-key PoP is reported as `PopVerificationError` /
    `POP_VERIFICATION_FAILED` instead of `CONSTRAINT_VIOLATED`. Update
    alerting that matches the error type.
  - `_workflow_id` and `_workflow_namespace` are reserved. An activity with an
    argument or parameter of either name now fails.
  - An off-list signal is dropped instead of failing the run. Replaying a
    closed 0.3.2 history whose run failed on such a signal reports
    nondeterminism.
  - `temporalio` 1.33.0 or later is required.
- **MCP.** `MCPVerifier(config=...)` denies arguments no rule reads unless the
  warrant allows unknown fields, and `SecureMCPClient` tools raise
  `ConfigurationError` when no warrant is in scope.
- **Denial text.** `WhyDenied.suggestion` links to the bare Explorer. Use
  `why_denied(...).explorer_url` for the pre-filled link.
- **TypeScript (beta).** Several inputs are stricter (see Changed). One-use
  approvals apply only when a `nonceStore` is passed.

### Added
- **`ControlPlaneClient.status`.** Reports the connection state
  (`registering`, `connected`, `degraded`, `standalone`, `stopped`), the last
  error, and buffered, flushed and dropped audit event counts. It does no I/O,
  so a health check can read it. Rust callers pass an
  `Arc<ControlPlaneStatus>` to the new `start_heartbeat_loop_with_status` and
  keep a clone to read. `HeartbeatConfig` has the same fields as in 0.3.2, so
  existing struct literals still compile.
- **Optional filesystem open on the Rust guard.** The `filesystem` feature
  pins a local jail with `path_jail` 0.5 and opens an authorized `Subpath`
  argument from `AuthorizedCall::open`. The logical ceiling and the host
  directory are executor configuration. `Subpath` stays lexical. `atomic`
  fails where the kernel cannot enforce the open. The open rejects a
  non-regular file and extra hard links unless the caller turns those checks
  off. Symlinks are always rejected. The open refuses an argument that is
  not already normalized, so `//`, `.`, `..`, `\`, and a trailing slash cannot
  bypass `Pattern` or `NotOneOf`. Every covering `Subpath` must sit inside the
  executor ceiling. Creating a file requires Linux x86_64 or aarch64; elsewhere
  the executor creates the file and the tool opens it with `write_truncate`.
  Filesystem capabilities require an explicit access limit by default, with
  narrow presets for read, existing-file write, append, and create-new access;
  `allow_handler_selected_access` is the explicit opt-out. Filesystem types are
  exported by `sdk::prelude`. `Workspace::new` probes descriptor-path support so
  a misconfigured host fails at startup instead of on its first request.
  `FilesystemError` converts to `std::io::Error` and keeps `NotFound` and
  `PermissionDenied`. Linux x86_64 and aarch64 do not fall back when `openat2`
  is unavailable. Every platform verifies the opened descriptor's exact path
  spelling before returning or truncating it, including on case-folding
  filesystems. Linux performs that check through `/proc/self/fd` and fails
  closed if it is unavailable. Errors from the open do not include the host path. Python
  and TypeScript callers are unchanged; Python still checks a path with
  `path_jail` and then reads it, on every platform, which is not a
  kernel-enforced open.
- **One-use approvals for in-process TypeScript tools.**
  `tenuo.tool(raw, { allow, nonceStore })` records each approval that an
  allowed call carried, keyed on signed approval fields, before the tool body
  runs; a second use is denied with `TENUO_INSUFFICIENT_APPROVALS`. The
  `NonceStore` shape and the "Replay store unavailable" failure match the MCP
  verify path, and `onNonceStoreError` is accepted as there.
- **`Session.toWireString()` (TypeScript).** The whole warrant chain as one
  string, the same CBOR stack encoding as `present().warrant`, for places
  where only a single string fits. `sessionFromWire()` imports it.
- **Temporal: delegated warrants at workflow start.** `warrant_chain=` on
  `tenuo_headers`, `execute_workflow_authorized`, `start_workflow_authorized`,
  `tenuo_warrant_context` and `create_scheduled_workflow_with_warrant` sends
  the parent chain in `x-tenuo-warrant-chain`, so a delegated warrant reaches
  workers that trust only the root. Workers need no change.
- **Temporal: workflow-scoped capabilities.** A capability that constrains
  both `_workflow_namespace` and `_workflow_id` (for example with `Exact` or
  `Pattern`) is limited to that workflow. The client fills both from
  `workflow.info()` when signing and the worker fills them from
  `activity.info()` before verifying. Constraining only one of the pair fails
  closed.
- **`WhyDenied.explorer_url`.** The pre-filled Explorer link, for local
  debugging. It carries the warrant and arguments, so keep it out of logs.
- **TypeScript examples.** A runnable `@tenuo/core` quickstart
  (`example:basic`), a BullMQ job-authorization example, and a LangChain.js
  protected-tool example. CI runs the BullMQ and LangChain.js examples
  against the packed package.

### Changed

- **TypeScript: stricter inputs (beta API).** `tenuo.session({ tools })`
  refuses a tool whose `allow` is `{}` unless the session's own `allow` names
  that capability, because an empty capability in a warrant accepts any
  arguments. `tenuo.tool()` requires `allow` and rejects unknown policy keys;
  `session()` and `issue()` reject unknown keys; `execute()` rejects option
  keys that look like a misspelled Tenuo option (other keys still pass through
  to the wrapped tool); `narrow()` rejects a `minApprovals` below the parent's
  instead of ignoring it; `session({ ttlSeconds: 0 })` throws instead of
  using the default lifetime; `sessionFromWire()` rejects a string that looks
  like joined tokens with a pointer to `toWireString()`.
- **TypeScript MCP verify consumes approvals.** With a `nonceStore`,
  `mcp.verify()`, `mcp.handler()`, and `@tenuo/mcp` also record the approvals
  an allowed call carried, so a freshly signed PoP cannot reuse them.
- **FastAPI path and query arguments are typed.** `TenuoGuard`'s default
  extraction passed every path and query value as a string, so numeric
  constraints such as `Range(max=100)` always denied. Declared parameters are
  now validated against the endpoint's annotations with pydantic (lists
  through `getlist()`). Undeclared parameters and values that fail coercion
  stay raw strings. Custom `extract_args` is unchanged.

### Fixed

- **`guard_agent()` and `auto_protect()` route LangChain 1.x executors
  through the guarded tools.** `AgentExecutor` moved to `langchain_classic`
  in LangChain 1.x, so the wrapper fell back to one that reported
  `TenuoTool`s while the executor kept running the original tools. Both
  locations are now supported, and an agent that cannot be rebuilt around
  the guarded tools, including a `create_agent()` graph, raises
  `ConfigurationError` pointing to `TenuoMiddleware`. `SecureAgentExecutor`
  also works with `langchain_classic`.
- **LangGraph `guard_node()` verifies the warrant before the node runs.**
  It previously only bound the warrant, so an untrusted, expired or
  wrong-holder warrant let the node run. The warrant must now chain to a
  trusted root, be unexpired and be held by the bound key. `required_tools`
  checks that the warrant grants each tool instead of authorizing a call
  with empty arguments, which denied tools with constrained arguments.
- **Observe mode lets LangChain and LangGraph calls without a warrant run.**
  `TenuoTool` and the `TenuoToolNode` / `TenuoMiddleware` tool-call check denied a call
  with no usable warrant even in observe mode; they now log it as an
  `OBSERVE: would deny` and run it. Enforce mode is unchanged.
- **`TenuoToolNode` sends authorization events to the control plane.** The
  enforcement hooks captured the control plane before it was resolved, so
  no events were sent unless one was passed explicitly.
- **The `langgraph` extra installs a `TenuoToolNode`-capable LangGraph.** On
  Python 3.10+ it now requires `langgraph>=1.0` and
  `langgraph-prebuilt>=1.0.2`, the first release with the tool-call hooks
  `TenuoToolNode` needs.

- **OpenAI `guard()` checks async clients.** On `AsyncOpenAI`,
  `chat.completions.create()` returned the raw coroutine, and the awaited
  result was never verified, so every tool call ran unchecked. `create()` now
  awaits and verifies on async clients, sync and streaming.
- **AutoGen streams verify every buffered tool call.** `guard_stream` verified
  only when `finish_reason` was `"tool_calls"`, so a stream ending in `stop`,
  `length`, or no finish reason emitted unverified tool calls. Calls are now
  verified on any finish reason and again at stream end, keyed by index so a
  call split across deltas is not denied.
- **FastAPI async `extract_args` is awaited.** An extractor that awaited
  `request.json()` passed a coroutine to enforcement, so body fields could
  never be authorized. A sync extractor that returns an awaitable fails
  closed with a 500.
- **FastAPI denial logs show argument names only.** The denial warning
  logged the full argument dict.
- **Denial text carries no warrant or argument values.** `why_denied()`
  appended an Explorer link whose query held the warrant token and call
  arguments, and that text reached exceptions, observe logs, audit events,
  `denial_reason` and A2A errors.
- **LangGraph `guard_node` receives LangGraph config.** It now advertises
  the node's own parameters plus `config`, so `tenuo_key_id` is honored and
  `runtime` and `store` still reach the node.
- **Temporal warrant sources resolve.** `EnvWarrantSource` and
  `CloudTriggerWarrantSource` compared `expires_at` to an int, so every
  resolve raised `TypeError`. Both use `is_expired()`.
- **Temporal Nexus forwards a workflow chain once.** Without an explicit
  `warrant`, `tenuo_execute_nexus_operation` appended the workflow warrant to
  a chain that already ended with it, so the delegated path always failed.
- **Temporal reports PoP failures as `POP_VERIFICATION_FAILED`.** A missing
  or wrong-key PoP was reported as `CONSTRAINT_VIOLATED`. Untrusted issuers
  keep their existing type.
- **Temporal `warrant_chain=` takes one shape everywhere.** The workflow start
  helpers took the parents only and rejected a chain that ended with the leaf,
  while `tenuo_execute_activity`, the Nexus helpers, and
  `tenuo_complete_async_activity` required the full chain ending with the leaf.
  The same list could not be passed to both. Every Temporal helper now accepts
  either the parents, root-first, or the full chain ending with the leaf, and
  both produce the same headers. The leaf anywhere but last is still rejected
  with `TenuoContextError`.
- **Temporal activities are authenticated before approvals.** A task with a
  copied warrant header and a missing or wrong-key PoP could reach
  `approval_handler` before it was denied. The worker now verifies the chain
  and PoP first and calls the approval handler only when an authenticated
  call needs approval. PoP failures raise `POP_VERIFICATION_FAILED`.
  Out-of-scope calls are still denied before an approver is asked.
- **Temporal dropped-signal warning is logged once.** The warning for a signal
  outside `authorized_signals` ran in workflow code on every replay. It is now
  skipped during replay, like the dropped-signal audit event and metric.
- **Temporal retry window and approval order match the verifier.**
  `retry_pop_max_windows=40` covers about 10 minutes on the past side.
  Ten immediate retries under Temporal's default backoff take about 7
  minutes. The activity worker denies an out-of-scope call before asking
  an approver, then still checks trust, expiry, revocation, and PoP after
  approvals return.
- **Temporal: a plain worker no longer breaks Tenuo-protected activities in
  the same process.** A worker without the Tenuo plugin re-imports `tenuo`
  inside its workflow sandbox, and that copy re-installed `Warrant.bind` and
  the other Python extension methods on the shared `tenuo_core` classes.
  Afterwards `Warrant.bind` returned the sandbox copy of `BoundWarrant`, so
  every authorized activity was denied with `Expected BoundWarrant, got
  BoundWarrant`. A copy of `tenuo` imported inside a Temporal workflow sandbox
  no longer replaces extension methods that are already installed.
- **Temporal: `Replayer` works with `EnvKeyResolver`.** Keys were preloaded only
  in the worker's activities hook, which `Replayer` never calls, so replaying
  any workflow that scheduled an authorized activity reported a
  nondeterminism error. `TenuoTemporalPlugin` now preloads keys when it
  configures a `Replayer`.
- **Temporal docs.** `workflow_grant()` and `workflow_issue_execution()`
  examples pass constraint objects (`Exact`, `Range`) instead of raw values,
  which are rejected. The documented `temporalio` floor is now 1.33.0,
  matching the `temporal` extra.
- **TypeScript `revoke()` errors carry a code.** An untrusted issuer reports
  `TENUO_UNTRUSTED_ROOT`, a bad signature `TENUO_SIGNATURE_INVALID`, and a
  malformed or rolled-back list `TENUO_CONFIGURATION`.
- **TypeScript docs match behavior.** `narrow()` clamps a longer `ttlSeconds`
  to the parent's expiry rather than rejecting it; `guardHandler()` enforces
  the name it is given, not the name it is registered under; the npm package
  READMEs no longer link to files outside the package.
- **`UrlSafe` domain policy applies to every host.** `allow_domains` previously
  constrained DNS hostnames but not public IP literals, so a warrant limited
  to `api.example.com` could still authorize `https://8.8.8.8/`. Allow- and
  deny-list patterns are now validated and canonicalized by the core, public
  IPs require an explicit matching entry, and malformed patterns fail closed.
  This is a v1 security erratum: existing allowlisted warrants become more
  restrictive when evaluated by an updated verifier; their wire encoding is
  unchanged. Attenuation checks validate both policies, so a chain carrying a
  malformed pattern now fails verification, and the Python `UrlSafe()`
  constructor raises on one. A child may now narrow `*.example.com` to
  `example.com`, which the wildcard already matched.
- **A2A audit timestamps are valid ISO 8601.** `AuditEvent.to_dict()` appended
  `Z` to an aware UTC `isoformat()`, so audit records carried
  `...+00:00Z`, which strict parsers reject. They now end in a single `Z`;
  naive timestamps are taken as UTC and offset timestamps are converted to UTC.
- **A2A `trust_delegated=False` also rejects WarrantStack chains.** The
  setting was only honored for the legacy `X-Tenuo-Warrant-Chain` header. A
  delegated chain packed into `X-Tenuo-Warrant` as a WarrantStack was accepted
  regardless. Both transports now raise `UntrustedIssuerError` when the leaf's
  issuer is not a trusted root and `trust_delegated=False`.
- **A2A servers accept real warrants with default settings.**
  `A2AServer(require_audience=...)` defaulted to `True` and required an `aud`
  claim, but tenuo-core warrants have no audience field, so a server built
  from the quickstart rejected every warrant with `AudienceMismatchError`.
  The default is now `False`. Passing `require_audience=True` or setting
  `TENUO_A2A_REQUIRE_AUDIENCE=true` behaves exactly as before.
- **An off-list Temporal signal no longer ends the workflow.** With
  `authorized_signals` set, a signal name not on the list raised
  `TemporalConstraintViolation`, which the plugin registers as a workflow
  failure, so anyone who could signal the workflow could end the run. The
  signal is now logged and dropped and the run continues.
- **Dropped Temporal signal audit callbacks are sandbox-safe.** Workflow code
  now writes the DENY event to a bounded, non-blocking worker queue, and a
  daemon dispatcher invokes `audit_callback` outside the Temporal sandbox.
  This lets normal sinks perform I/O without blocking the workflow thread.
  Delivery is best-effort and replay-suppressed; callback failures are logged,
  while queue overflows are counted inline and reported by the dispatcher so
  logging handlers never run on the workflow thread. The denied metric retains
  its fixed `signal:<unlisted>` label.
- **MCP: `MCPVerifier(config=...)` is closed-world.** With a
  `CompiledMcpConfig`, arguments no extraction rule read (`follow_symlinks`,
  a nested `query.where`) reached the tool unchecked, and a config `default`
  was checked while the tool ran with its own default. Unread arguments are
  now checked as unknown fields under their dotted path, as in raw mode, and
  the tool receives the default that was checked. A config object that cannot
  list its rules is refused. A used default on a wildcard or indexed path is
  refused when it cannot be injected unambiguously. `CompiledMcpConfig`
  exposes rule listings and the fields defaulted by each extraction.
- **MCP denial docs.** The middlewares return denials as `isError` tool
  results with the code in `structuredContent.tenuo.code`, not JSON-RPC
  errors; the docs now say so, and document `nonce_store` replay protection
  and its effect on identical calls in one PoP window.
- **MCP client tools deny calls with no warrant in scope.** Calling a
  `SecureMCPClient.tools[...]` wrapper (and the LangChain tools built from
  it) with neither a warrant nor a signing key in scope logged a warning and
  called the server anyway. It now raises `ConfigurationError` and the server
  is not called, matching `call_tool(warrant_context=True)`. To keep the old
  behavior in development, configure `dev_mode=True, allow_passthrough=True`.
  MCP 1.9.4 clients also keep working: calls omit the unsupported `meta`
  keyword when empty and use the standard wire request when injecting warrant
  metadata.
- **OpenAI Agents SDK: `guard_agent()`.** Checks every tool call an agent
  makes before the tool runs, by attaching a Tenuo tool guardrail to each
  function tool, each MCP server and every agent reachable through handoffs.
  Hosted tools, and MCP servers on SDK releases without tool guardrails, are
  refused rather than left unchecked. Requires `openai-agents` 0.3.3 or later.
  Agent input guardrails only see the agent's input, not the model's tool
  calls, so `TenuoToolGuardrail` placed in `Agent(input_guardrails=...)` now
  raises `OpenAIConfigurationError` (`CFG_006`) pointing to `guard_agent()`. Switch
  existing Agents SDK integrations to `guard_agent()`.
- **OpenAI `guard()` checks every tool call a client can return.** Clients
  from `with_options()` and `copy()` were unwrapped, and
  `beta.chat.completions.parse()` passed through unverified; both are now
  guarded, and `with_raw_response`, `with_streaming_response`, `realtime`,
  `conversations` (which can return stored tool calls), the raw HTTP methods,
  and the rest of `beta` raise
  `OpenAIConfigurationError` (`CFG_005`). Custom tool calls and Responses
  `custom_tool_call`, `local_shell_call`, `shell_call`, `apply_patch_call` and
  `computer_call` items, plus client-executed `tool_search_call` items, were
  never checked; they are now authorized by name and input and denied unless
  explicitly allowed. Chat streaming keys tool
  calls by choice as well as index, so `n>1` streams can't mix calls, and
  joins tool names split across chunks. Streamed calls, malformed and
  duplicate-key arguments, and buffer overflows now emit audit events.
- **OpenAI `guard()` checks legacy `function_call` responses.** A model
  called with the older `functions=` parameter returns its call on
  `message.function_call` (or `delta.function_call` when streaming), which the
  guard did not read, so a denied function reached the app. It is now
  checked like a tool call on every chat surface, sync and async, streamed or
  not, and removed in `skip` and `log` modes. A call with malformed arguments
  is also removed in those modes instead of raising.
- **OpenAI denial text carries no argument values.**
  `OpenAIConstraintViolation` included the rejected value in its message,
  which `guard()` and `guard_agent()` log, return to the model, and send to
  the control plane as the denial reason. The message now names the tool and
  argument only; the value is still on the exception's `value` attribute.
  `check_constraint` logs the type of a value whose constraint raised, not
  the value.
- **`openai-agents` floor is 0.3.3.** `guard_agent()` needs tool guardrails,
  added in 0.3.3, and `TenuoToolGuardrail` in `input_guardrails` now raises,
  so the `openai` extra no longer allows earlier releases.
- **A2A server skill constraints apply with proof of possession.**
  Constraints declared with `@server.skill(..., constraints=...)` were only
  checked when `require_pop=False`, so with the default `require_pop=True` a
  server-level `Subpath("/data")` did not stop `path="/etc/passwd"` when the
  warrant allowed it. They are now checked on every call.
- **Bare A2A skill constraint classes are refused at registration.** A class
  such as `constraints={"path": Subpath}` has no bounds. With
  `require_pop=False` it was checked as `isinstance(value, Subpath)`, which
  rejected every call, and with `require_pop=True` it was never checked.
  `@server.skill` now raises `TypeError` for it; pass an instance such as
  `Subpath("/data")`.
- **`ControlPlaneClient.shutdown()` no longer panics.** It built its Tokio
  timer outside the runtime, so every call from Python, including the
  `atexit` hook that runs on every exit with a connected client, printed
  `there is no reactor running` and skipped the stop signal. Shutdown now
  closes the audit channel, signals the background task and waits for its
  final flush, returning as soon as it finishes instead of sleeping the full
  timeout. It releases the GIL while waiting and accepts any float timeout.
  (#806)
- **Audit events survive a control plane outage instead of being dropped
  silently.** The audit task started only after registration, so while the
  control plane was unreachable the channel filled at `audit_batch_size`
  events and the rest were discarded without a log or count; the CLI
  authorizer dropped every event emitted before registration. Events are now
  buffered from startup (up to 10× `audit_batch_size`) and sent as soon as
  registration succeeds, in requests of at most `audit_batch_size` events.
  Past the cap, only the oldest events beyond it are dropped, instead of 90%
  of the buffer at once. A rejected request drops only its own events. Failed
  sends back off from 2s to 60s; shutdown still makes one immediate final
  attempt rather than waiting out `Retry-After`. Every lost event is counted.
- **Control plane outages print one notice instead of one line per retry.**
  The client prints when it cannot reach the control plane, loses contact
  after registering, reconnects, or drops unsent events. The per-attempt
  registration lines and the `flushed N audit events` line now go to
  `tracing` only. Registration retries are jittered so a fleet does not
  reconnect in lockstep.
- **Python `Shlex` rejects every unquoted shell operator.** The tokenizer
  merges adjacent operator characters into one token, and the check compared
  tokens against a fixed list, so combinations such as `|&`, `>|`, `&>`, `<>`
  and `>&` were allowed. Any unquoted run made only of `();<>|&` is now
  rejected, in `matches()` and in `explain`, while quoted and escaped merged
  literals retain their previous behavior. The Rust `Shlex` used in warrants
  was not affected.
- **Python `Shlex` no longer stops reading at `#`.** Python's `shlex` starts
  a comment at any unquoted `#`, but a shell only does so at the start of a
  word, so `ls a#b; rm -rf /` passed `Shlex(allow=["ls"])` while the shell
  ran `rm`. `#` is now an ordinary character: operators after it are
  rejected even after a real comment (`ls # ; x`), and `ls#x` is checked as
  the binary `ls#x`. The new `Shlex.tokenize()` is the split `matches()` and
  `explain` share. This affects `@guard`, the OpenAI and AutoGen guards, and
  A2A skill constraints. The Rust `Shlex` used in warrants already rejected
  these commands.
- **`tenuo.testing` grant assertions check real grants.** `assert_can_grant`
  passed the parent's `timedelta` TTL to the grant builder, so every grant
  failed with `TypeError`, and `assert_cannot_grant` passed for any grant,
  including a valid narrowing. Children now expire with the parent.
  `assert_cannot_grant` passes only for an attenuation refusal
  (`MonotonicityError`, `ClearanceViolation`, `LimitError`), matches
  `expected_reason` against `"<ExceptionType>: <message>"`, and still fails
  when given a custom `message`.
- **`tenuo.testing` helpers recognise pytest and unittest.** Detection looked
  for the word `pytest` inside the running test id and inspected the wrong
  object for unittest, so the helpers raised "only works in test
  environments" unless `TENUO_TEST_MODE=1` was set. Docs and docstrings now
  show the warrant form of `assert_authorized` / `assert_denied` entered with
  `with` and use the `error_code` values that are actually raised.
- **Temporal docs describe sandbox signing and signal allowlists as they behave.**
  `VaultKeyResolver`, `AWSSecretsManagerKeyResolver`, and
  `GCPSecretManagerKeyResolver` call `resolve_sync` on a thread the workflow
  sandbox blocks, including when the cache is full, so a long `cache_ttl`
  does not make them usable for PoP signing. Workflow workers sign with
  `signing_key=` or a resolver whose `resolve_sync` returns a key already in
  memory. `authorized_signals` and `authorized_updates` are worker
  settings, and an off-list update is rejected.
- **Temporal history sizes count the chain header that is actually sent.**
  `x-tenuo-warrant` is the gzip-compressed leaf. `x-tenuo-warrant-chain` is
  base64 of the uncompressed stack. A 3-hop Activity is about 1.9–2.7 KB,
  about 0.4–0.55 MB across 200 Activities. The 10,240-event warning still
  arrives before the 10 MB warning.
- **CrewAI and ADK docs match the current APIs.** Delegation examples pass
  `warrant_chain` and trusted issuer keys. CrewAI tool snippets use
  `crewai.tools.tool`, and per-agent hooks use `@before_tool_call(agents=[...])`.
  ADK `map_skill` maps a constraint name to the tool argument, and `TenuoPlugin`
  is registered on the Runner.
- **A2A client signs proof of possession.** `A2AClient.send_task` and
  `send_task_streaming` imported `tenuo_core.ConstraintValue`, which the
  extension does not export, so every signed request failed before it was
  sent. Arguments are now passed to `Warrant.sign`, which already
  canonicalizes plain values.
- **Google ADK Tier 1 checks follow the core's closed-world rules.** A
  `Wildcard()` on one argument admitted every unlisted argument, a call that
  left out a constrained argument ran with the tool's default unchecked, and
  arguments whose names start with `_` skipped their constraints. `Wildcard()`
  now covers only its own argument, every constrained argument is required,
  and `_`-prefixed arguments are checked; `_allow_unknown=True` remains the
  opt-out for unlisted arguments. This applies to `GuardBuilder.allow()`,
  `GuardBuilder.from_tools()` and `TenuoGuard(require_pop=False)`.
- **Google ADK enforces `ScopedWarrant` in the guard and keeps session state
  copyable.** A `TenuoGuard` used as an agent's `before_tool_callback` ran on a
  `ScopedWarrant` scoped to another agent; only `TenuoPlugin` checked the
  scope. The guard now denies it. A `ScopedWarrant` around a `Warrant` made
  `InMemoryRunner` fail with `TypeError: cannot pickle`; it now copies and
  pickles as the warrant's base64 form. `scoped_warrant()` uses the
  `__tenuo_warrant__` key the guard and plugin read (it used
  `tenuo_warrant`), stores `Warrant` objects encoded, and clears an ADK
  `State`, which has no `pop()`.
- **Google ADK denies approval failures instead of ending the run.** A
  refused approval, a missing approval handler, or an approval that failed
  verification raised out of `before_tool_callback` and stopped the Runner.
  The call is now denied with an `authorization_denied` result. `TenuoPlugin`
  accepts `approval_handler=` and `approvals=`.

### Security

- **Certificate crates updated for RustSec advisories.** `rustls-webpki`
  0.103.16 and `webpki-root-certs` 1.0.10 in the Rust and Python builds.

## [0.3.2] - 2026-10-02

### Upgrade notes

This patch release changes behavior that some deployments depend on. Check
these before upgrading:

- **Upgrade MCP clients and servers together.** A 0.3.1 peer and a 0.3.2 peer
  disagree on the proof whenever tool arguments contain `null` (at any depth,
  including list elements) or an integral float such as `1.0`, in either
  direction. Such calls are denied with `invalid_pop` until both sides run
  0.3.2. Calls without nulls or integral floats keep working across versions.
- **Move authorizer health probes to port 9091.** `/health`, `/healthz`,
  `/ready` and `/status` no longer answer on the authorization port (9090).
- **MCP tool arguments are size-limited.** Argument JSON is capped at 256 KiB,
  64 KiB of decoded string and key bytes in total (one string may use all of
  it), 4,096 values, 256 entries per object or list, and nesting depth 9.
  Larger calls are denied with `-32602` `payload_too_large`. 0.3.1 had no
  such limits in Python or TypeScript.
- **Google ADK: `TenuoPlugin` callbacks are async and keyword-only.** Code that
  calls `before_tool_callback` / `after_tool_callback` directly must `await`
  them and pass `tool_args=` instead of `args`.
- **Rust: guards no longer print denials to stderr by default.** Set
  `.denial_reporting(DenialReporting::Error)` to keep the old output.

### Breaking

- **MCP proofs cover `null` and treat integral floats as integers, so mixed
  versions disagree.** A 0.3.1 Python or TypeScript client removed `null`
  values before signing; a 0.3.2 verifier keeps them, so it rejects those
  calls. A 0.3.2 client signs `null` and signs `1.0` as `1`; a 0.3.1 verifier
  strips `null` and keeps `1.0` a float, so it rejects those calls. Rust to
  Rust differs only for integral floats. Upgrade both sides. Envelope
  encoding itself is compatible in both directions (see Changed).

- **Google ADK `TenuoPlugin` callback signatures changed** to match ADK's
  `BasePlugin`: `before_tool_callback`, `after_tool_callback` and
  `before_agent_callback` are `async` and keyword-only, and the tool callbacks
  take `tool_args=` instead of `args`. Under a real ADK `Runner` the plugin
  did not work before (see Fixed), so only code that called these callbacks
  directly is affected.

- **Authorizer health and status endpoints moved to a separate port.**
  `tenuo-authorizer serve` now answers `/health`, `/healthz`, `/ready` and
  `/status` only on a dedicated health listener, `--health-port` (env
  `TENUO_HEALTH_PORT`, default 9091, bound to `--health-bind` / `TENUO_HEALTH_BIND`,
  default the `--bind` address; `0` disables it). On the authorization port
  (9090) those paths are now ordinary requests: they need a matching route and
  a warrant like any other path. In Unix-socket mode the socket no longer
  serves them either, and a TCP health listener starts only if
  `--health-port` is set (on `127.0.0.1` unless `--health-bind` says
  otherwise). To migrate:
  - Point liveness/readiness probes and any health or `/status` checks at port
    9091 (the Helm chart and the Envoy/Istio quickstart manifests now use a
    named `health` container port; if you override the chart's
    `livenessProbe` / `readinessProbe`, use `port: health`).
  - Expose or allow 9091 wherever you ran probes against 9090 from outside
    the pod (Docker `-p 9091:9091`, network policies, load balancer checks).
  - Only as a stopgap, `--legacy-health-on-main-port` (env
    `TENUO_LEGACY_HEALTH_ON_MAIN_PORT`, Helm `health.legacyOnMainPort`) also
    serves the old routes on the authorization port and logs a startup
    warning. It is unsafe behind Envoy/Istio HTTP ext_authz without a
    `path_prefix`; see Security below. **Deprecated: the flag, its env var
    and the Helm value are removed in 0.4.0.**

### Security

- **Envoy HTTP ext_authz without `path_prefix` let `/health`, `/healthz`,
  `/ready` and `/status` bypass authorization.** The authorizer serves those
  paths itself and answers 200, and Envoy's HTTP ext_authz forwards the
  client's original path to the authorizer by default. With the
  `http_service` example previously in `docs/enforcement.md` (no
  `path_prefix`), a client request to one of those four paths was treated as
  authorized and forwarded to the backend without a warrant. Other paths were
  not affected, and the gRPC-based quickstarts never reached the authorizer at
  all. If you deployed from that example, set `path_prefix: /ext_authz` on the
  ext_authz `http_service` (Istio: `pathPrefix`) and prefix your gateway route
  patterns with `/ext_authz/`, as the updated docs now do. The authorizer
  itself no longer answers those paths on the ext_authz port: they are served
  only on the separate health port (see Breaking above), so a missing
  `path_prefix` no longer turns them into an unauthenticated ALLOW. Keep the
  prefix as defense in depth, and do not combine
  `--legacy-health-on-main-port` with an unprefixed ext_authz config.

### Added

- **One `_meta.tenuo` envelope in the core.** `sign_meta` and `decode_meta` are
  the producer and consumer of that object. The proof covers the core's parse
  of the argument JSON text, and JSON null stays in that map. Python and
  TypeScript translate a host value into that text and call the core; they do
  not pick a base64 alphabet or omit null from the proof. Warrant matching
  still ignores a null field. The canonical warrant stack, signature, and
  approval tokens are standard base64, which a previous server already
  decodes. `decode_meta` still accepts an envelope already issued as unpadded
  URL-safe base64. An integral number is the same proof whether the text says
  `1` or `1.0`, in every SDK including the Rust SDK's `Call`. Adding or
  removing null invalidates the proof, including
  null list elements. The shared vector is
  `tests/vectors/tenuo-meta.json`.

- **Holder signing, approval hashes, and receipt chains in the Rust SDK**
  (#751):
  - `PresentedAuthority::prove` and `mcp_meta::sign_meta`: the holder side of
    the proof path, so a caller can build `_meta.tenuo` without a local
    `Guard`. `sign_meta` takes the enforcement point's proof timestamp and
    window. `TransportError::ProofFailed` is new.
  - `ApprovalRequest::matches` checks request-hash consistency;
    `matches_warrant` also checks display metadata against a trusted warrant
    before human review. `sdk::approve_request` takes that warrant and rechecks
    the reviewed request, including its message, approvers, threshold, and expiry.
    An empty approver list is refused. The nonce is random and expiry is
    capped at the warrant's. `ApprovalError::RequestMismatch` is new.
  - `receipt::verify_chain`: verify signatures, a single signer, and
    `prev_receipt_hash` links across a non-empty run of receipts.

- **Strict JSON parsing for tool-argument text** (#755).
  `parse_json_strict` and `Call::try_from_json_str` walk every object,
  including nested values, and reject a repeated key. Python
  (`parse_strict_json`) and the WASM build (`parseStrictJson`) expose the
  same check. Python then parses that text with `json.loads`, and
  TypeScript with `JSON.parse`, so numbers, `null`, and keys match the
  value the tool executes. OpenAI, AutoGen, and the CLIs use it where the
  argument string is still available. `MCPVerifier.verify` and `mcp.verify`
  still take an object the host already parsed; a duplicate key is not
  visible there.

- **Linux aarch64 Python wheel.** Releases publish a `manylinux_2_28_aarch64`
  wheel next to the existing Linux x86_64, macOS arm64, and Windows wheels, so
  `pip install tenuo` on ARM Linux no longer builds from source. Linux wheels
  are built for glibc 2.28 and imported on Debian bookworm before publishing,
  and the release checks each platform tag (#743).

- **`TenuoServerMiddleware` for the official MCP SDK 2.x.** A
  `ServerMiddleware` for `MCPServer` / low-level `Server` that runs
  `MCPVerifier` on every `tools/call` before params validation, accepting the
  envelope from `_meta.tenuo` or the gateway-safe `arguments._tenuo` carrier,
  and forwarding `clean_arguments` with the carrier removed. Tools keep plain
  signatures. This is what makes `inject_warrant="argument"` usable with
  decorated tools: pydantic rejects a `_tenuo` parameter, and the SDK prunes
  unknown arguments before the handler runs, so the carrier could previously
  only be consumed by a raw `tools/call` handler (#719).
  Register decorated tools with `@authorization.tool(mcp)` so a post-validation
  guard also checks that final arguments match the verified request. Unsigned
  defaults and SDK transformations fail closed; callers must send exact final
  values. `raw_handler=True` is restricted to low-level dispatch that executes
  clean arguments unchanged.

- Python `verify_receipt` checks a signed receipt without importing the Rust extension directly.

- **Delegated warrants verify in the CrewAI, Google ADK, AutoGen, OpenAI, and
  LangChain adapters without `chain_scope`.** Every place these adapters
  accept a warrant (constructors, `with_warrant(...)` builders, and helpers
  such as `guard()`, `verify_tool_call()`, `create_tier2_guardrail()`, and
  `guarded_step()`) now takes an optional `warrant_chain=` (parents,
  root-first, excluding the leaf), matching LangGraph and `BoundWarrant`. The
  warrant itself may also be the whole chain as one token: an encoded
  WarrantStack string or a root-first list of warrants. For Google ADK this
  includes the session-state warrant. Passing a stack together with
  `warrant_chain=` raises `ConfigurationError`. Parents are passed to
  `enforce_tool_call` unchanged, so verification is the same as before: the
  chain must reach a trusted root and the leaf's constraints still apply.
  When no chain is given, `chain_scope()` still applies. The chain is only
  verified on the Tier 2 (Proof-of-Possession) path; Google ADK with
  `require_pop=False` stays Tier 1 and does not cryptographically verify it.

### Changed

- **MCP boundary hardening:** one Rust MCP decoder, bounded argument parsing,
  captured argument snapshots, and structured, audited Python parsing denials.
  The bounds are 256 KiB of argument JSON, 64 KiB of decoded string and key
  bytes in total (a single string or key may use all of it), 4,096 values, 256
  entries per container, and depth 9; anything larger is denied with `-32602`
  `payload_too_large`. Python and TypeScript had no argument-size limits in
  0.3.1. `verify_meta_pop` / `verifyMetaPop` are the proof-only check. Shared
  conformance cases now include delegated chains, approvals and malformed
  input. See the MCP guide for numeric and compatibility rules.

- **`_meta.tenuo` is one envelope.** New clients write standard base64, so a
  server from the previous release can decode the warrant stack and the
  signature. That server still rejects the proof when the arguments contain
  null or an integral float such as `1.0`, and a new server rejects those
  calls from an old client, so client and server must both be on this release
  for such calls. `decode_meta` still accepts unpadded URL-safe text, including
  line-wrapped text. The proof covers JSON null. Clients that previously
  removed null before signing must upgrade and re-sign the actual arguments;
  verifiers do not retry against a null-stripped map. Float parsing preserves
  the host's IEEE-754 value, and TypeScript executes the argument snapshot
  verified before asynchronous replay admission.
  - Python `enforce_tool_call` proofs now include `None` arguments instead of
    stripping them, matching the MCP path.
  - TypeScript `verify()` returns the JSON form of the caller's arguments:
    `null` values are kept, `undefined` is dropped, and values JSON cannot
    represent throw. `wireArgs` keeps `null` too. A non-string entry in
    `approvals` is rejected instead of being filtered out.

- **The `tenuo` crate enables `serde_json`'s `float_roundtrip` feature.** It
  makes float parsing exact, so a proof signs the same float on every peer.
  Cargo unifies features, so this also changes `serde_json` float parsing in
  any crate that builds alongside `tenuo`.

- **Guards no longer log denials by default** (#751). `DenialReporting` now
  defaults to `Debug`, which writes nothing; the caller receives every
  `Denial`. `Guard::builder`, `Runtime::builder`, `Tenuo::local`, and
  `Tenuo::enforcement` use that default. The previous default, `Error`,
  printed each denial message to stderr, and messages can quote argument
  values. Set `.denial_reporting(DenialReporting::Error)` to restore it.

### Fixed

- **Temporal approval handlers can request retries.** Retryable
  `ApplicationError`s from sync or async handlers propagate unchanged for pending
  approvals or transient service failures. Pending attempts do not execute the
  activity; returned approvals still require full authorization on retry.
- **Calls outside the warrant's capabilities are denied before any approval is
  requested.** When an approval gate matched a call that also broke the
  warrant's constraints (wrong payee, amount over the limit, tool not granted),
  the approval handler ran first and the call was denied only afterwards. The
  shared enforcement path and the Temporal interceptor now run the
  `approval_requirement` preflight first and deny with the constraint reason,
  so an approver is not asked to override a capability constraint. This preflight
  is deny-only; issuer trust, expiry, revocation, PoP, and collected approvals
  still require full authorization before execution.
- **Temporal `authorized_signals` / `authorized_updates` apply to a signal or
  update delivered in the workflow's first activation.** Update-with-start,
  and an update sent immediately after start, run the handler before
  `execute_workflow` registered the run config, so the allowlist saw no
  config and let the call through. The inbound interceptor now registers
  the run for those handlers. Early registration is scoped and cleaned up on
  rejection, handler failure, or cancellation if the workflow body never starts;
  overlapping handlers retain their context until the last handler exits.
- **Helm chart: authorizer pods start.** The chart ran
  `command: ["tenuo-authorizer", ...]`, but the distroless image's binary is
  `/tenuo-authorizer` (the ENTRYPOINT) and is not on `PATH`, so pods failed
  with "executable file not found". The chart now passes `args`.

- **Envoy and Istio quickstarts now work end to end.** The Envoy all-in-one
  manifest had invalid YAML, both quickstarts configured gRPC ext_authz (the
  authorizer only serves HTTP ext_authz), their `gateway.yaml` used a schema the
  authorizer rejects, and the "demo warrant" was a truncated placeholder. The
  configs now use HTTP ext_authz with a `path_prefix` (so the authorizer's own
  `/health`, `/ready` and `/status` cannot be reached through the proxy and
  answer 200 for a client request), pin image versions, and ship a
  `demo_warrant.py` helper plus a Docker Compose e2e test that runs in CI. The
  Istio quickstart also no longer overwrites the mesh config, enables sidecar
  injection, and tests from inside the mesh instead of through port-forward.
  The nginx example now forwards the original method and path.

- **Authorizer: early denials carry `x-tenuo-deny-reason` in debug mode.**
  `missing_warrant` (401), `invalid_warrant` (400), `no_route` (404) and the
  other pre-authorization errors now set the header like 403 denials do, so it
  reaches clients through Envoy's `allowed_client_headers`.

- **MCP docs no longer show `_tenuo: dict | None = None` as a tool parameter.**
  That signature fails at registration on the official SDK; the docs now point
  at the two middlewares and the raw-handler form.

- **`TenuoPlugin` (Google ADK) now works under a real ADK `Runner`.** It did
  not match ADK's `BasePlugin` contract: it never called
  `BasePlugin.__init__(name=...)`, so the `PluginManager` failed on
  `plugin.name`; its callbacks were synchronous, but ADK awaits them; and
  `before_tool_callback` / `after_tool_callback` took `args`, while ADK passes
  `tool_args=` by keyword. The callbacks are now `async` with ADK's
  keyword-only signatures, and the tool check uses
  `TenuoGuard.async_before_tool`. A new `name=` argument (default `"tenuo"`)
  sets the plugin name. Code that called these callbacks directly must now
  `await` them and pass keywords. The existing tests mocked `google.adk`, so a
  new test drives the plugin through a real `InMemoryRunner`.
  Expired and wrong-agent session warrants are cleared through ADK's tracked
  state assignment API, preserving revocation without calling unsupported `pop`.

- **`SecureAPIRouter` (FastAPI) works again on FastAPI 0.120 and later.**
  It was a wrapper that delegated to an inner `APIRouter`. FastAPI 0.120+
  includes routers lazily, by reference, which a wrapper cannot satisfy, so
  `app.include_router(router)` silently registered nothing and every protected
  route returned 404. `SecureAPIRouter` is now a real `APIRouter` subclass, so
  the documented `app.include_router(router)` and nested includes work on
  every supported FastAPI version. `router._router` still works for code that
  used it as a workaround. No test included a `SecureAPIRouter` in an app;
  one now does, and it fails on the old class under current FastAPI.

## [0.3.1] - 2026-09-23

### Breaking

Both changes are in the Python SDK. Code written against 0.3.0 may need
updating; see the linked entries below for the full rationale.

- **`BoundWarrant.validate()` and `headers()` now require a trust anchor.**
  They previously trusted the warrant's own issuer, so every warrant validated
  by construction. Supply roots with the new `trusted_roots=` parameter, at
  bind time, through `tenuo.configure()`, or from a `Runtime`; a delegated
  warrant presents its parents with `warrant_chain=`. Without any of these,
  both raise `ConfigurationError`. See the Security entry below.
- **`GrantBuilder.tool()` and `tools()` raise after `inherit_all()`.** They add
  parent capabilities rather than narrowing, so calling them after
  `inherit_all()` — which already selects every parent tool — now raises
  `ValidationError` instead of silently keeping them all. The narrowing idiom
  is `retain_tool()` / `retain_tools()`. See the Fixed entry below.

### Security

- **`Pattern` is documented as a string glob, not a path boundary, and
  `pathGlob()`/`path_glob()` provide the safe composition.** `Pattern`'s `*`
  crosses `/`, so `Pattern("*.json")` admits `/etc/passwd.json`; guidance that
  presented it as protection against arbitrary file access was wrong. The new
  helper pairs `Subpath` with `Pattern` so the value must stay under a root and
  match the glob, which is decided after path normalization and so is not
  defeated by `..` or a shared textual prefix like `/workspace-evil`. An `All`
  constraint can now be narrowed to an `Exact` value that every conjunct
  already admits, so a delegatee can still pin a path glob to one file.
- **TypeScript/WASM constraint expressions fail closed on unknown options.**
  A raw constraint object (JSON/YAML policy, `narrow()`, approval-gate
  `when`/`exempt`, `constraintBounds`) with a key its kind does not accept,
  or a value of the wrong type, is now rejected when the policy compiles
  instead of being silently ignored; `{ kind: "urlSafe", domains: [...] }`
  previously compiled to an unrestricted `urlSafe`. The `@tenuo/core`
  builders reject misspelled options at the call site with
  `TenuoConfigurationError`.
- **Core chain verification hardening.** Multi-warrant chains must begin with
  a depth-0 warrant without a parent hash, and a child may not claim an
  issuance time before its parent. `Authorizer::with_max_token_lifetime()` can
  enforce a deployment-specific warrant lifetime ceiling. Empty `All([])`
  constraints now fail closed instead of matching every value; empty `Any([])`
  keeps its existing deny-all behavior.
- **`BoundWarrant.validate()` no longer accepts self-signed authority.**
  It built its `Authorizer` from the warrant's own issuer, so every warrant
  was trusted by construction and any `trusted_roots` passed at bind time were
  silently ignored — a warrant `enforce_tool_call` denied could still validate.
  It now resolves roots exactly as enforcement does (call argument, bind-time
  roots, `tenuo.configure()`, `Runtime`) and raises `ConfigurationError` when
  none are available. **Breaking:** `validate()` and `headers()` now require a
  trust anchor. New `trusted_roots=` and `warrant_chain=` parameters let
  callers supply one and present a delegated warrant's parents.

### Fixed

- **TypeScript unknown-field hint no longer suggests `pattern("*")`.** The
  closed-world denial hint pointed at a match-everything string glob, which
  is not a boundary and is the widening the guidance elsewhere warns against.
  It now says to name the argument with the tightest constraint that admits
  the real values, use `wildcard()` only when the value does not change what
  the tool does, or remove the argument if the tool does not act on it.
- **MCP warrants can cross `_meta`-stripping gateways.**
  `SecureMCPClient(inject_warrant="argument")` carries the warrant, PoP, and
  approvals in reserved `arguments._tenuo`; `MCPVerifier` removes it before
  verification and tool dispatch, and rejects conflicting `_meta` and argument
  envelopes.
- **Linux wheels install on glibc 2.28 and newer.** Release wheels were built
  natively on `ubuntu-latest` and tagged `manylinux_2_38`, so `pip install
  tenuo` refused the wheel on Ubuntu 20.04/22.04, Debian 11/12, RHEL 8/9,
  and the default `python:3.x` Docker images, falling back to a source build
  that needs a Rust toolchain. The Linux wheel is now built in the
  `manylinux_2_28` container; CI installs it on `python:3.12-slim-bookworm`
  (glibc 2.36) to prove it.
- **Python SRL builder chaining.** `SrlBuilder.revoke()`, `revoke_all()`,
  `version()`, and `from_existing()` now return the builder as documented, and
  the publicly exported `SrlBuilder` can be constructed directly.
- **LangGraph delegated warrants can present their chain.** A warrant issued
  by a supervisor is not signed by a trusted root, so a sub-agent holding one
  was denied with `Root warrant issuer is not trusted` and the only documented
  workaround was an undocumented `chain_scope()` around the invocation.
  `TenuoToolNode` and `TenuoMiddleware` now read a `warrant_chain` state field
  (parents root-first, excluding the leaf, as `Warrant` objects or base64
  tokens) and accept a `warrant_chain=` constructor default. A chain that
  cannot be read, does not hash-link to the leaf, or does not root in
  `trusted_roots` denies the call.
- **Python grant tool selection and range errors.** `GrantBuilder.tool()` and
  `tools()` now add the named parent capabilities with their existing
  constraints instead of retaining from an initially empty builder, never
  overwrite a narrower `capability()` already set for the same tool, and
  report a missing parent tool, or an issuer parent, with a specific error.
  After `inherit_all()` they raise instead of silently keeping every parent
  tool; the narrowing idiom is `retain_tool()` / `retain_tools()`.
  `RangeExpanded` messages no longer print the literal text `hint=hint`.
- **MCP client denial messages read once.** `SecureMCPClient` built its typed
  exceptions by feeding the already-formatted `denial_reason` back into
  constructors that format their own sentence, producing messages such as
  `Tool 'Tool 'write_file' is not authorized' is not authorized` and
  `Constraint 'path' not satisfied: Constraint 'path' not satisfied: ...`.
  Denials now map to `ConstraintViolation`, `ToolNotAuthorized`,
  `ExpiredError`, `RevokedError` (new for `error_type="revoked"`), and
  `AuthorizationDenied` from their structured parts, so each message reads
  once and `details` carries the tool, field, or warrant id.
- **`ExpiredError` carried the reason where the warrant id belongs.**
  `EnforcementResult.raise_if_denied()` and the AutoGen adapter passed
  `denial_reason` as the warrant id, yielding
  `Warrant 'Warrant has expired' has expired`. They now pass `warrant_id`.
- **`SecureMCPClient.close()` no longer raises on transport teardown races.**
  anyio `ClosedResourceError` / `BrokenResourceError` (bare or in an
  `ExceptionGroup`) from the streamable-HTTP transport's own background tasks
  are logged at debug level and dropped; anything else still propagates.
  Session state is cleared either way.
- **Temporal provider snapshots survive config copies.** Copying a
  `TenuoPluginConfig` with `dataclasses.replace()` used to keep the
  "providers already primed" flag while dropping the last-known-good trusted
  roots and revocation list, so the copy had nothing to fall back on when a
  refresh failed and built its `Authorizer` with no revocation list. Both
  halves now travel as one immutable record, and readiness is derived from it
  rather than tracked separately.
- **`rustls` 0.23.45** in `tenuo-core/Cargo.lock` and `tenuo-python/Cargo.lock`
  (RUSTSEC-2026-0285).

### Added

- **`tenuo-denial-triage` agent skill.** Diagnoses a denied call from the
  SDK's own diagnostics and receipts, classifies the denied check, and ranks
  fixes from "fix the call" to "widen minimally at the issuer", with an
  explicit never-list (closed-world opt-out, wildcards on material
  arguments, longer TTLs, new trusted roots, optional-warrant modes). Install
  with `npx skills add tenuo-ai/tenuo --skill tenuo-denial-triage`. The skills
  validator now validates evidence structure and reports advisory behavioral
  results for any skill under `tests/agent-skills/<skill>/`.
- **`tenuo.enforce_tool_call`, `tenuo.enforce_tool_call_async`, and
  `tenuo.EnforcementResult`** are exported from the package. They are what
  every adapter calls under the hood, and are the right entry point for tests
  and custom integrations that need a single authorization decision without
  a framework.
- **Agent skill re-pin automation.** Publishing a release runs the Agent skill
  re-pin workflow, which re-pins `tenuo-agent-authorization` to the new tag and
  opens the change for review. The skill validator now fails, on every branch,
  when a release tag exists that the skill does not pin.
- **Installable agent-authorization skill.** Coding agents can install
  `tenuo-agent-authorization` with `npx skills add tenuo-ai/tenuo --skill
  tenuo-agent-authorization` for Python, TypeScript, and Rust effect-boundary
  integrations, deny-before-effect tests, architecture patterns, and common
  security footguns.
- **TypeScript minimal `@tenuo/mcp` v2 example.**
  `tenuo-ts/packages/mcp/examples/v2` runs an in-memory official v2 client
  and server with one `guardTools()` tool, one `tenuo.mcp.attach()` call
  that is allowed, and one swapped-argument call that is denied before the
  handler runs. `pnpm example:mcp:v2` runs it. (#570)

### Changed

- **Agent skill boundaries.** `tenuo-warrant` now stops at warrant issuance
  and delegation, `tenuo-audit` routes application enforcement work to the
  authorization skill, and release-tagged SDK references are validated against
  one version contract.
- **LangChain / LangGraph guidance.** `TenuoMiddleware` is the recommended
  path for LangChain 1.x `create_agent()`. `TenuoToolNode` remains the
  path for existing LangGraph `StateGraph` graphs. The experimental label
  is dropped.

## [0.3.0] - 2026-09-11

0.2.6 was prepared on `main` but never published. This release supersedes
it and carries the same changes under a minor version bump, because the
Rust API changes below are source-incompatible with 0.2.5.

### Breaking

- **Public enums are `#[non_exhaustive]`.** Thirty-seven public enums in
  `tenuo` now carry the attribute, including `GuardError`,
  `DelegationError`, `RevocationMode`, `DenialReporting`, `RevocationError`
  (new `UnavailableAt` arm names the floor path), `TransportError`,
  `RuntimeError`, `ApprovalRequirement`, and the SDK build-error enums.
  Exhaustive `match` expressions in downstream crates need a wildcard arm.
  Cargo treats `0.2.x` as one compatible line, so this ships as 0.3.0 rather
  than 0.2.6.
- **Connect token version is required.** `ConnectToken::parse` rejects a
  missing `v`, `v=0`, and any version other than 1. Tokens issued without
  `v` fail at parse after upgrade.
- **Malformed `settings.trusted_roots` entries fail startup** instead of
  being ignored. Existing gateway configs that contained invalid hex must be
  corrected before upgrading the authorizer.
- **`Tenuo::local` and `DataPlane` are deprecated.** `Runtime` is the
  primary holder entry (`Runtime::builder()`), and `drain_receipts` /
  `drainReceipts` are deprecated in favour of `peek_receipts` +
  `acknowledge_receipts`. Crates that deny warnings need to migrate or
  allow `deprecated`.

### Added

- **Typed approval-gate preflight.** `Warrant.approval_requirement(tool, args)`
  returns `NotGated`, `Exempt`, `Required`, or `Denied` using the same
  constraint matcher as the authorizer. Capability failures and ungranted
  tools are `Denied` so an approval UI does not collect a signature the
  authorizer will reject. `Warrant.inspect_approval_gate(tool)`
  distinguishes no gate, an unconditional whole-tool gate, and a
  per-argument conditional gate so SDKs do not parse raw
  `tenuo.approval_gates` CBOR keys. Python: `approval_requirement` /
  `inspect_approval_gate` (also on `Warrant`). TypeScript:
  `approvalRequirement` / `inspectApprovalGate` / `evaluateApprovalGates`.
  WASM: `approval_requirement` / `inspect_approval_gate`. Boolean
  `evaluate_approval_gates` stays on the gate-map-only evaluator so
  split-view callers (PoP args vs constraint args) still see a firing
  gate. TypeScript also exports `evaluateApprovalGates`.
- **Holder `Runtime` and `Session` (`sdk`).** Persist an Ed25519 identity,
  configure trust / TTL fallback / receipt policy once, and bind each
  warrant into a session. `peek_receipts` is the snapshot;
  `acknowledge_receipts` removes items. `drain_receipts` is deprecated. Sessions created
  before the first SRL keep the TTL fallback until a list is applied, then
  enforce that list on the next check. `SignedRevocationList::{from_base64,
  to_base64}` is the decode API. `ConnectToken::resolve_endpoint` accepts a
  caller-provided base for relative `/v1` tokens.
- **Python holder Runtime.** `HolderIdentity`, `ConnectToken.parse`, and
  `Runtime` own identity, trusted roots, the current signed revocation list,
  `session_from_wire` / `session_scope`, and an aggregate receipt outbox
  (`peek_receipts` / `acknowledge_receipts`). `drain_receipts` is a
  deprecated alias of `peek_receipts`. Receipts are removed only after
  acknowledgement. `Runtime.install()` is the
  process default when no session is in scope. MCP, FastAPI, A2A, and
  Temporal accept `runtime=` and authorize inbound calls through
  `verify_inbound_call`.
- **`tenuo_core.ReceiptIssuer`.** Local receipt-v1 signing.
  `ConnectToken` parse is strict version 1, redacts credentials in
  `repr`/`str`/`Debug`, accepts padded Base64URL and `r` /
  `registration_token` aliases, and exposes `needs_endpoint_base` /
  `resolve_endpoint`.
- **Shared holder-lifecycle vectors.** Rust, Python, and TypeScript load
  `tests/vectors/holder-lifecycle.json` for connect-token parse, identity
  derivation, and receipt outbox flags.
- **TypeScript holder Runtime.** `createTenuo.runtime({ identity, trustedRoots,
  revocationList?, receipts })` owns identity, roots, SRL refresh
  (`applyRevocationList`), and `sessionFromWire`. `receipts: "collect"` retains
  tool, `present()`, MCP attach, and verify/handler receipts until
  `acknowledgeReceipts()`. `drainReceipts()` is a snapshot of the same buffer.
  No network and no hosted defaults.
- **TypeScript connect-token parse.** `createTenuo.parseConnectToken` accepts
  a complete `tenuo_ct_…` token (padded or unpadded Base64URL, version 1).
  Relative endpoints resolve only with `token.resolveEndpoint({ localBase })`.
  Rust and WASM parsers now share prefix, padding, `/v1` strip, and the `r` /
  `registration_token` aliases.
- **TypeScript holder identity.** `createTenuo.generateIdentity()` and
  `createTenuo.identity(holderKey)` redact the secret from JSON, inspect, and
  `toString`. No filesystem API in core.
- **`RuntimeBuilder::revocation_floor_path`.** Persist SRL floors at an
  explicit path so a read-only or root-owned identity mount does not fail
  `Runtime::build`. File-store errors name the floor path.
- **`Authorizer::installed_revocation_list`.** Public so adapters can refuse
  to roll a newer verifier list back to a stale Runtime SRL.
- **Authorizer trust from gateway YAML and Helm env.** `settings.trusted_roots`
  is applied to the live `Authorizer`. The chart sets `TENUO_TRUSTED_KEYS` from
  `config.trustedRoots` and passes through `env`, including falsy values.
- **Shared control-plane URL normalizer and status-aware retry.** Trailing
  `/v1` is stripped once. Registration retries 429/5xx/network until shutdown
  and honours `Retry-After`. Event batches that return 400 are dropped.
- **`RuntimeBuilder::revocation` and Session delegation/diagnostics.**
  `ttl_fallback` selects the public `RevocationMode::TtlUntilSrl`.
  `Tenuo::local` and `DataPlane` are deprecated; `Runtime` is the primary
  holder entry. `TtlOnly` runtimes reject `apply_signed_revocation_list`.
- **Rust SDK receipt parity.** Deny receipts on check, guard, received, and
  async paths. Previous-receipt hash, trusted-roots hash, and SRL commitment
  come from the tracker when present. TypeScript `Runtime` signs verifier
  receipts with the holder identity.
- **`connect_token` is always compiled.** WASM uses the core parser. Rust
  `Debug`/`Serialize` redact secrets.
- **Sidecar SRL floor.** The chart mounts an `emptyDir` at
  `/var/lib/tenuo/srl-floor` and sets `TENUO_REVOCATION_FLOOR`. Opening the
  floor fails closed when a control plane and trusted root are configured.
  A read-only root filesystem without that env var now exits at startup
  instead of warning and running without a floor.

### Fixed

- **Sign-path `ApprovalRequired`.** `_enforce_tool_call` raises again when
  `verify_mode == "sign"` and no handler is configured. Verify mode still
  maps the gate to an `EnforcementResult`. Adapters that catch the
  exception (`@guard`, LangChain, CrewAI, LangGraph, ADK) keep a request
  hash instead of a false constraint explanation.
- **`Authorizer.installed_revocation_list`.** Exported so
  `apply_runtime_revocation` can refuse to roll a verifier holding v5
  back to a Runtime list at v1.
- **`DeferredEmitter` delivery contract.** A full queue no longer blocks
  the request thread. The newest decision is shed and counted on
  `shed_count`. Failed sink delivery is retried in place with backoff
  (five attempts, interruptible by `close`) and then dropped and counted
  on `retry_drops`. It is not re-queued and not retried in a tight loop.
- **Python Runtime multi-hop sessions.** `session_scope` and `Session`
  install the decoded parent chain on `chain_scope`, so a root →
  intermediate → holder stack authorizes instead of failing as
  `UntrustedRoot`.
- **Receipt outbox overflow.** A full collector no longer turns an allow
  into a denial. The new receipt is dropped, `receipt_overflows` counts
  it, and the authorized call proceeds.
- **`HolderIdentity.load_or_create` races.** The complete key is written
  and fsynced to a unique `0600` temp file, then the destination is
  claimed atomically. A concurrent loser loads the winner. Destination
  is never visible half-written.
- **Runtime `acknowledgeReceipts` follows emission order.** Session
  receipts always land on the runtime outbox, including when the tool was
  built on another `createTenuo` instance. Acking `n` removes the oldest
  emitted wires by identity. `receiptMax` must be a positive integer.
  `Session` now requires `peekReceipts` / `drainReceipts` /
  `acknowledgeReceipts` (empty snapshots are fine for non-runtime
  implementers).
- **Receipt overflow under `RequiredBeforeExecution`.** A full memory sink
  returns `Unavailable` so the guard denies. Best-effort still proceeds and
  counts the overflow. The previous `Ok(overflow ref)` silently bypassed
  the required-evidence check. `MemoryReceiptSink::with_capacity(n)` caps
  allows and denies separately (up to `2 * n` stored). Classification
  reads the payload once; counters update on push and drop.
  `overflowed()` is the combined drop count. An undecodable payload is
  rejected without consuming a budget. Required-evidence callers must
  `acknowledge_receipts` or they are denied after the allow cap.
- **Sidecar shutdown flush.** After HTTP drains, the audit sender is dropped
  and the flush loop is joined so queued events are delivered. A 429
  records a not-before time and skips flushes until then. The audit
  buffer is capped on every enqueue, including during backoff. A failed
  final drain logs the events actually dropped and does not say it will
  retry.
- **Receipt chain under concurrency.** Previous-hash and sign run under
  the link lock; persist runs outside it. A sink panic does not poison
  later checks. The lock recovers from poison. A signer without a sink
  still advances the chain. Persist failure rolls the reserved link
  back when this receipt is still the tip.
- **Received-path deny receipts omit an unverified PoP.** The wire
  signature is embedded only for denials that run after PoP verification
  (constraint and approval). Chain, expiry, untrusted-root, and invalid
  PoP denials use the before-PoP shape. Async holder denials carry the
  PoP after it is signed. Preflight cancellation and deadline denials
  emit a deny receipt.
- **TypeScript `ToolPolicy.allow` is typed against the wrapped tool.**
  Keys are bound to the tool's argument keys, so a policy naming an
  argument the tool does not take is a compile-time error. Partial,
  optional, empty, zero-argument, and broad-index policies still
  type-check.
- **TypeScript: published source maps are usable.** `@tenuo/core` and
  `@tenuo/mcp` JavaScript maps embed the original TypeScript
  (`sourcesContent`), so debuggers and `node --enable-source-maps` show SDK
  source instead of pointing at `../src/*.ts` files that are not in the
  package. Declaration maps are no longer published; editors fall back to the
  `.d.ts` files.

### Changed

- **WASM `evaluate_approval_gates` fails closed** on an invalid warrant,
  malformed gate map, or unparseable arguments (`approval_required: true`
  plus `error`). Previously those cases returned `approval_required: false`.
- **`drainReceipts()` is a snapshot.** It matches `peekReceipts()`. Only
  `acknowledgeReceipts(n)` removes items. A second drain is not empty.
- **TypeScript: invalid constraint definitions throw `TenuoConfigurationError`**
  (`TENUO_CONFIGURATION`) instead of a generic `Error`. Validation rules and
  messages are unchanged. Code that catches `TenuoError` or switches on `code`
  now sees builder mistakes too.
- **`tenuo-wasm` 0.3.0.** `make version-check` runs in CI and covers Rust,
  WASM, Python, TypeScript, and `@tenuo/mcp`. Compatibility matrix lists
  those artifacts.
- **Python `AnyValue`.** Importing `Any` emits `DeprecationWarning`. The OR
  combinator is `AnyOf` (Rust type alias, Python, TypeScript `anyOf`).
  `email`, `min`, `max`, and `Shlex` stay product features.
- **Gateway `clock_tolerance_secs` is applied** to the live `Authorizer`.
- **Sidecar graceful shutdown.** SIGTERM/ctrl-c drain the HTTP server, then
  the audit flush. SRL fetch goes through `RevocationTracker` with a file
  floor; a file-loaded list is accepted into the tracker. The sidecar
  re-fetches on every heartbeat so an unchanged version does not go stale.
  Request checks consult `latest()`. A fixed 60-second warm-up allows
  only when the tracker has never accepted a list; a stale or failed
  tracker still denies. Tracker max-age is `max(300s, heartbeat + 60s)`
  so an interval at or above 300 seconds cannot flap the gate.

## [0.2.5] - 2026-09-06

Python `tenuo==0.2.5`, Rust `tenuo@0.2.5`, TypeScript `@tenuo/core@0.2.5-beta.0`
(npm `beta`). Same protocol line; TypeScript stays on the beta dist-tag.

### Added

- **TypeScript: full constraint set**, matching Python: `range`, `min`,
  `notOneOf`, `regex`, `wildcard`, `cidr`, `urlPattern`, `urlSafe`, `shlex`,
  `contains`, `subset`, `anyOf`, `all`, `not`, `cel`, plus `under(root, {
  caseSensitive, allowEqual })`.
- **TypeScript: persistent issuer keys.** `createTenuo({ root:
  createTenuo.issuerKeyFromEnv(...) })` (also `FromHex` / `FromBytes` /
  `generateIssuerKey`) mints warrants from a Node control plane without
  `NODE_ENV=development`.
- **TypeScript: delegation to another agent.** `session({ holder, maxDepth })`
  and `narrow(session, allow, { holder, terminal, maxDepth })` bind a child to
  someone else's key. `session({ kind: "issuer", issuableTools, ... })` plus
  `tenuo.issue()` mint execution warrants without the root key. Depth and
  terminal violations raise `TENUO_DEPTH_EXCEEDED`.
- **TypeScript: inspect, explain, present, verify.** `session.inspect()`,
  `tenuo.explain()`, and `tenuo.present()` / `tenuo.verify()` for any
  HTTP/RPC boundary (`mcp.attach` / `mcp.verify` use the same path).
  Approvals, signed revocation lists, and `createTenuo.verifyReceipt()` /
  `verifyReceiptChain()` are public.

### Changed

- **`tenuo[mcp]` / `tenuo[fastmcp]` require `mcp>=1.9.4`.** `tenuo[crewai]`
  requires `crewai>=1.5`. Older extras installed versions that failed at
  import or first use.
- **TypeScript: `sessionFromWire()` with the wrong holder key** throws
  `AuthorizationDeniedError` (`TENUO_INVALID_POP`). A copied warrant is not
  authority. `@tenuo/mcp` requires `@tenuo/core@0.2.5-beta.0`.

### Fixed

- **FastMCP 4 denials** return a real error `ToolResult` and keep
  `_meta.tenuo` on version-pinned 4.x calls.
- **MCP SDK 2.x tool schemas.** `SecureMCPClient` and the LangChain bridge
  read `Tool.input_schema` (was empty).
- **TypeScript: `memoryNonceStore({ ttlSeconds })`** rejects non-positive or
  non-finite TTLs at construction (default remains 180 seconds).

## [0.2.4] - 2026-09-01

### Breaking

- **Untrusted root is no longer a signature failure.** Authorizer and
  DataPlane raise `Error::UntrustedRoot` (wire 1406 / `untrusted-root`).
  Python maps this to `UntrustedRoot` / `error_type="untrusted_issuer"`;
  denial receipts write key 10 as `untrusted-root`. Hosts that caught
  `SignatureInvalid` for a foreign issuer must switch.
- **Temporal `TenuoPluginConfig` rejects two previously ignored SRL
  settings.** `revocation_refresh_secs` without a provider, or both
  `revocation_list` and `revocation_list_provider`, raise
  `ConfigurationError` at worker construction.

### Added

- **Signed authorization receipts (opt-in).** Rust issues and verifies
  tamper-evident allow/deny receipts. Python: `ControlPlaneClient(...,
  receipt_sink=...)` defaults to `DeferredEmitter(sink, maxsize=256)` —
  call `flush_receipts()` before reading the sink. Pass
  `receipt_emitter=JournalEmitter(path)` for crash-durable emission.
  Inspect with `tenuo receipt verify|chain`. Incomplete signed payloads
  are now rejected.
- **Rust SDK (`sdk` feature, default off).** `Guard`, delegation,
  `Diagnostics`, and a `prelude`. Optional `receipts`, `otel`,
  `mcp-transport`, `http-transport`, `async`, and `test-utils`. Decisions
  still come only from `Authorizer`. `RevocationMode::{TtlOnly, SignedSrl}`
  is required at guard construction. `ObservingGuard` records would-allow /
  would-deny without gating. `check_chain_with_context()` takes one
  `VerificationContext`; an unrepresentable `as_of` is
  `Error::InvalidEvaluationInstant`.
- **TypeScript SDK beta.** `@tenuo/core@0.2.4-beta.0` and
  `@tenuo/mcp@0.2.4-beta.0` on the npm `beta` tag (Node 20+). WASM-backed
  decisions, MCP attach/verify, optional MCP v2 server adapter. API may
  still move.
- **Temporal Nexus authorization.** Caller helpers
  (`tenuo_nexus_headers`, `tenuo_execute_nexus_operation`,
  `tenuo_start_nexus_workflow`, …) plus handler verify
  (`verify_nexus_operation`, `@tenuo_nexus_operation`). Workers that
  serve Nexus must set `TenuoPluginConfig.nexus_endpoint`; inbound Nexus
  starts are authorized by default. Callers must send `x-tenuo-tool-name`
  and `x-tenuo-arg-keys`. Native receipt-v1 emits when a `receipt_sink` is
  configured.
- **Temporal dispatch helpers.** Per-activity warrant override
  (`tenuo_execute_activity(..., warrant=, key_id=)`). Exported
  `create_scheduled_workflow_with_warrant()` (headers, not memo) and
  `tenuo_complete_async_activity()` (local preflight; not a Temporal
  enforcement boundary).
- **Optional approval-gate display message.** `ToolApprovalGate.message`
  (max 200 UTF-8 chars) is copied onto adapter denial surfaces. Not part
  of `request_hash`, receipts, or error codes.

### Changed

- **Receipt emission is asynchronous** for a bare `receipt_sink=`. Call
  `flush_receipts()` before reading an in-memory sink.
- **`tenuo.mcp` supports MCP SDK 1.x and 2.x** via `tenuo.mcp._compat`.
- **IETF Draft**: `draft-niyikiza-oauth-attenuating-agent-tokens-01`.

### Fixed

- **Missing-tool denials are `tool_not_allowed`**, not
  `constraint_violation`.
- **Temporal revocation and receipts.** SRL providers fail worker
  construction on a bad first fetch; later refresh failures keep the last
  good snapshot. Rollback / same-version content change is rejected.
  Nexus and activity denials now carry `authorizer`, `presented_chain`,
  and a typed `error_type` so native receipts get a real decision code.
  `verify_chain()` expires singleton roots; Python
  `Authorizer.set_revocation_list()` requires a trusted, valid SRL.
- **MCP 2.x denials were readable as successes** (`isError` → `is_error`).
  `MCPVerifier.verify()` accepts both SDK `_meta` shapes. Server docs
  now use `params.meta`.
- **`h2` 0.4.16** in `tenuo-python/Cargo.lock` (RUSTSEC-2026-0258).
  PR-time dependency audits cover both Rust workspaces.

### Security

- **TypeScript MCP examples: `@modelcontextprotocol/sdk` 1.25.1 → 1.26.0**
  (GHSA-8r9q-7v3j-jr4g, GHSA-345p-7cg4-v4c7). DevDependency of
  `@tenuo/core` only.
- **Explorer test lockfile: `undici` 7.28.0 → 7.29.0** via npm override.
  Not shipped in the Python/Rust SDKs.

## [0.2.3] - 2026-07-02

Covers all changes since the `v0.2.0` release. (Git tags `v0.2.1`/`v0.2.2` were
never released from `main` and are superseded by this entry.)

### Added

- **Distinct `InsufficientApprovals` retry signal across every integration.**
  Partial multi-sig (some approvals supplied, threshold not met) now surfaces as
  a typed, retryable signal instead of collapsing into a generic access denial —
  in MCP (server + client), FastAPI, Temporal, A2A, LangGraph, OpenAI, AutoGen,
  CrewAI, Google ADK, LangChain, and the `@guard` decorator. The signal carries
  structured counts — `got`/`need` (HTTP and MCP wire) or `required`/`received`
  (Python exceptions and A2A) — so callers can build a retry-with-approval loop
  without parsing human-readable denial strings. (#466, #484)
- **Unix domain socket serving mode for the authorizer** (`--socket`,
  `--socket-mode`, `--socket-group`), letting non-root local clients connect over
  a filesystem socket. (#463, #465)
- **`cloud` optional-dependency extra** (`pip install "tenuo[cloud]"`) for the
  Tenuo Cloud control-plane SDK.
- **Cross-adapter error-type contract tests** that pin each
  `EnforcementResult.error_type` to its per-integration signal, preventing
  integrations from silently drifting apart.

### Changed

- **A2A `INSUFFICIENT_APPROVALS` canonical wire code corrected from `1702` to
  `1700`** (JSON-RPC `-32020`), aligning with `wire-format-v1`. A2A clients that
  hard-coded `1702` for insufficient-approvals must update to `1700`.

### Fixed

- **Async Temporal approval handlers are now awaited** instead of being driven
  through a blocking `run_coroutine_threadsafe` call on the running activity
  loop, which could deadlock. The typed auth-denial branch now also honors
  `dry_run` / `on_denial`.
- **Restored Temporal denial metrics, audit events, and enforcement `WARNING`
  logs** without losing the typed wire error types.
- **Rust `FeatureNotEnabled` maps to a typed `FeatureNotEnabled` Python error**
  rather than a generic `RuntimeError`.

### Security

- **Fail closed on malformed approval wire payloads** instead of silently
  ignoring them: a malformed approvals header now surfaces as A2A `-32021`,
  FastAPI HTTP 400 (`invalid_approval`), and Temporal `invalid_approval`, rather
  than being dropped and treated as "no approvals supplied". (#466 follow-up)
- **Bumped `quinn-proto`** to resolve RUSTSEC-2026-0185. (#464)

## [0.1.0-beta.24] - 2026-06-11

### Fixed

- **Approval gate monotonicity when attenuating to subagents without gated tools.**
  A child warrant that drops a parent's gated capability (e.g. session has
  `web_fetch` + approval gate, researcher subagent has only `read_file`) may now
  drop the gate extension too. Previously this was rejected as
  `GatesStripped` even though the bypass was impossible.

## [0.1.0-beta.23] - 2026-04-24

### Fixed

- **Malformed warrant bytes at activity ingress now surface as a
  non-retryable `CHAIN_INVALID` denial** with a DENY audit event
  (`constraint_violated="malformed_warrant_header"`). Previously,
  CBOR-semantic errors from `Warrant.from_bytes` leaked out of
  `_extract_warrant_from_headers` as an uncaught
  `DeserializationError`, which could be treated as retryable by
  Temporal and was invisible to audit sinks.

### Changed

- **`TenuoPluginConfig.retry_pop_max_windows` default raised from `5` to
  `40` (±20 min).** The old default (±150 s) was tight enough that an
  activity retried more than ~3 times under Temporal's default retry
  policy (`initial_interval=1s`, `backoff_coefficient=2`,
  `max_interval=100s`) would fail PoP verification with a
  `PopVerificationError` marked non-retryable — turning transient
  backend failures into permanent workflow failures silently. The new
  default covers a 10-retry horizon (~13 min); the auto-widen for
  `approval_handler` workflows still kicks in for values at or below
  the default.
- **In-memory `PopDedupStore` default now logs at `WARNING`, not
  `DEBUG`.** Operators in any horizontally-deployed environment must
  notice that the default (`pop_dedup_store=None`) provides
  single-process replay protection only. Pass an explicit
  `InMemoryPopDedupStore()` to acknowledge the mode and silence the
  warning, or wire a shared backend (Redis, Memcached) for fleet-wide
  suppression.

### Added

- **`tenuo.temporal.TENUO_TEMPORAL_ACTIVITIES`.** Manual-setup users
  can now splat this tuple into `Worker(activities=[...])` to register
  the Tenuo-owned mint/delegation activity the same way
  `TenuoTemporalPlugin` does automatically. Forgetting it no longer
  makes `workflow_grant()` /
  `tenuo_execute_child_workflow(constraints=...)` fail at runtime
  with an opaque `ActivityError` — the registration path is now a
  single, documented import.

### Breaking

- **MCP Proof-of-Possession now always signs raw wire arguments.** Previously,
  when a `CompiledMcpConfig` was loaded on the client, `SecureMCPClient` would
  run `extract_constraints(...)` before signing and compute PoP over the
  extracted (renamed/coerced) view. The server did the same on its side, so
  PoP byte parity depended on both sides having *identical* configs loaded —
  a subtle drift mode caused every call to be rejected with
  "Signature verification failed" whenever the client had no config or a
  slightly different one. The PoP signature now covers the raw MCP
  `arguments` dict on both client and server; constraint extraction runs
  server-only and feeds only the policy-matching path. This removes an
  entire class of silent-denial misconfigurations but changes the bytes
  that go into the PoP digest — clients and servers must upgrade together.
- **Python `bool` arguments are now canonicalized as CBOR booleans (not
  integers).** `py_to_constraint_value` previously tried `i64` extraction
  before `bool`, and because Python's `bool` inherits from `int`, `True`
  and `False` silently became `ConstraintValue::Integer(1)` / `Integer(0)`
  on their way into the Rust core. The Rust side treated the same logical
  `true`/`false` as `ConstraintValue::Boolean`, giving a different CBOR
  encoding and therefore a different PoP digest across the FFI. Extraction
  order now checks `bool` first, so booleans stay booleans on both sides.
  This is a signed-bytes-format change that affects any tool-call
  argument dict containing Python `True` / `False`.
- **`ensure_tenuo_workflow_runner` and `attenuated_headers` are now
  internal.** Renamed to `_ensure_tenuo_workflow_runner` in
  `tenuo.temporal_plugin` and `_attenuated_headers` in
  `tenuo.temporal._workflow`; removed from `tenuo.temporal.__all__`
  and `tenuo.temporal_plugin.__all__`. Users wiring a worker manually
  should rely on the plugin (`TenuoTemporalPlugin`) or
  `TenuoWorkerInterceptor(..., task_queue=...)` / `register_worker_config`;
  child-workflow delegation should go through
  `tenuo_execute_child_workflow(...)`.
- **Worker-config registration is strict-match by `task_queue`.** The
  internal worker-config registry no longer has a "last registered"
  fallback slot or a "if only one is registered, use it" convenience
  path. Registration requires a non-empty `task_queue`; lookup returns
  `None` for any queue that wasn't registered explicitly. This closes
  a cross-tenant leak where one worker's config could route into
  another worker's mint activity in a multi-worker process. Callers
  that were relying on the fallback must now pass `task_queue=` to
  `TenuoWorkerInterceptor`, call `register_worker_config(...)`
  explicitly, or use `TenuoTemporalPlugin` (which self-registers).
  `tenuo_complete_async_activity()` gains an optional `task_queue=`
  kwarg for the same reason; omitting it skips PoP signing (with a
  debug log) instead of silently reaching for "whichever config
  registered last".

### Added

- **`TenuoWorkerInterceptor(config, task_queue=...)` and
  `register_worker_config(config, *, task_queue=...)`.** Manual
  (plugin-less) worker setups previously had to call an internal
  `_set_worker_config` helper to wire up the internal mint/delegation
  activity, so the documented "advanced" path silently broke
  `workflow_grant()` / `tenuo_execute_child_workflow(constraints=...)`
  / `delegate_warrant()`. `TenuoWorkerInterceptor` now accepts a
  `task_queue=` kwarg that self-registers the config on construction,
  and `register_worker_config` is the public escape hatch for setups
  that don't know the queue at interceptor-construction time.
  `TenuoTemporalPlugin` continues to register automatically; the
  kwarg only matters for the manual path. Forgetting to register
  now produces a `TenuoContextError` that names every registration
  path (plugin, constructor kwarg, helper) in the message.
- **Split-view authorize APIs in `tenuo-core`**: `Warrant::authorize_with_pop_args`,
  `Authorizer::authorize_one_with_pop_args`, and
  `Authorizer::check_chain_with_pop_args` accept separate `pop_args`
  (signed, covered by approval gates) and `constraint_args` (matched
  against the warrant's per-tool constraints). Exposed to Python via
  `authorize_one_with_pop_args` / `check_chain_with_pop_args`. The
  existing single-arg methods are thin wrappers that pass the same
  dict for both — no behavior change for non-transport callers.
- **`tenuo._pop_canonicalize.strip_none_values(args)`** — canonicalizer
  applied on both MCP sides before the Rust FFI boundary, so
  `Optional[...] = None` tool parameters no longer crash the
  canonicalizer.
- **Cross-language PoP canonicalization fixture**
  (`tenuo-core/tests/fixtures/pop_canonical.json`) pins the exact
  Ed25519 signature bytes that `Warrant::sign_with_timestamp` produces
  over a curated arg/key/warrant matrix. Asserted from Rust and Python;
  any future canonicalization drift is intentionally loud on one side
  and silent on the other. Regenerator lives at
  `tenuo-python/tests/unit/_regen_pop_canonical.py`.
- **MCP CI smoke lane** — new `MCP Smoke (FastMCP + SecureMCPClient)`
  job runs `test_mcp_ci_smoke.py`, a stdio subprocess test covering
  allow, deny, and `None`-arg behavior on real transport wiring, next
  to the in-process local-vs-server parity matrix in
  `tests/adapters/test_mcp_local_server_parity.py`.
- **Invariant test infrastructure** for cross-adapter drift — three
  permanent contracts replace the ad-hoc deep-review loops:
  `tests/adapters/test_boundary_contract.py` (every Tenuo exception
  with `error_code` must wrap to non-retryable `ApplicationError` with
  `type=error_code` and `__cause__` preserved — new exception classes
  join the sweep automatically),
  `tests/adapters/test_adapter_audit_invariant.py` (audit callbacks in
  Temporal / OpenAI / CrewAI must never re-raise, and must log
  failures with `exc_info=True`), and
  `tests/property/test_bounded_collections.py` (every long-lived cache
  in the Temporal integration stays within its documented bound under
  Hypothesis workloads). As a corollary, `tenuo.openai` and
  `tenuo.crewai` now log audit-callback failures with `exc_info=True`
  so operators see a traceback from every adapter.

### Fixed

- **Temporal tenant isolation in multi-namespace / multi-worker
  processes.** Two related defects could leak capabilities or signing
  keys across tenants when one Python process hosted multiple
  Temporal clients/workers:
  - Workflow-internal stores (`_workflow_headers_store`,
    `_workflow_config_store`, `_pending_activity_fn`,
    `_pending_activity_approvals`) were keyed by
    `workflow.info().workflow_id`, which is only unique per namespace.
    Two tenants sharing a workflow name would clobber each other's
    entries and cross-attach headers. They are now keyed by
    `workflow.info().run_id` (globally unique). The client-side
    `_headers_by_workflow_id` stays keyed by `workflow_id` (the only
    key available pre-run), but no longer mirrors into the
    run-scoped store.
  - The module-level `_worker_config` slot was last-write-wins across
    worker registrations, so Worker A's `_tenuo_internal_mint_activity`
    could sign child warrants with Worker B's key resolver. Replaced
    with `_worker_configs: Dict[task_queue, TenuoPluginConfig]`; the
    mint activity resolves its config through `activity.info().task_queue`.
    Regression coverage in `tests/adapters/test_tenant_isolation.py`.
- **`tenuo.temporal.TenuoPlugin` → `TenuoWorkerInterceptor`, no alias.**
  The old name collided with `TenuoTemporalPlugin` and
  `Worker(plugins=[TenuoPlugin(...)])` silently accepted an unusable
  argument. Import `TenuoWorkerInterceptor` directly.
- **Temporal auth errors now reach the wire with stable codes and
  non-retryable semantics** in both activity and workflow contexts.
  `ApplicationError.type` is the Tenuo `error_code`
  (`POP_VERIFICATION_FAILED`, `CONSTRAINT_VIOLATED`,
  `approval_required`, …) instead of the Python class name;
  `ApprovalGateTriggered` surfaces distinctly from
  `TemporalConstraintViolation`; missing `Authorizer`, and unexpected
  non-Tenuo exceptions inside the auth block (e.g. a custom
  `PopDedupStore` raising `RuntimeError`), wrap as non-retryable
  instead of letting Temporal's retry policy loop forever on a
  configuration bug. Every non-retryable `ApplicationError` in the
  Tenuo-Temporal package now goes through one construction site
  (`_build_non_retryable_application_error`), so the three-leg wire
  contract (stable `error_code` + `non_retryable=True` + `__cause__`
  preserved) is enforced by construction. Callers that previously
  hand-rolled the `ApplicationError` (activity-inbound wrapper,
  `_fail_workflow_non_retryable`, `_raise_non_retryable`, and
  `AuthorizedWorkflow.__init__` — the last of which was silently
  emitting `type="TenuoContextError"` instead of `type="CONTEXT_MISSING"`,
  breaking client-side branching on the wire code) now all delegate
  to the builder. Enforcement is belt-and-suspenders: a parametrised
  data sweep in `tests/adapters/test_boundary_contract.py` runs every
  Tenuo exception through the builder, and an AST guard in the same
  file fails if any `ApplicationError(...)` in `tenuo/temporal/**/*.py`
  is constructed outside the builder.
- **`TenuoClientInterceptor.set_headers_for_workflow` is bounded**
  with a TTL (default 1 h) and max-size (default 10 000) so clients
  that bind headers for workflow ids that never start don't leak
  memory. Added `discard_headers_for_workflow(workflow_id)` for
  explicit cleanup.
- **Audit-callback failures log with a traceback** on both ALLOW and
  DENY paths (`exc_info=True`), matching the control-plane sink.
  DENY-path audit loss is compliance-critical; operators can now
  diagnose the callback bug and recover the dropped record.
- **`set_activity_approvals` warns on overwrite** — back-to-back
  calls without an intervening `execute_activity` log a warning
  naming the `asyncio.gather` footgun (only the first dispatch would
  receive approvals). The docstring spells out the one-shot semantics.
- **`KeyResolver` errors normalize to `KeyResolutionError`** across
  `Vault`, `AWSSecretsManager`, `GCPSecretManager`, and the
  `EnvKeyResolver` decode path — every failure path (transport,
  permissions, decode) surfaces `KeyResolutionError from e`, so
  `__cause__` is preserved and callers have a single documented class
  to handle.
- **`SigningKey.__repr__` / `__str__` are explicitly redacted.**
  `repr(sk)` returns `SigningKey(public_key=<4-byte prefix>…, secret=[REDACTED])`
  instead of the default `<builtins.SigningKey object at 0x…>`,
  preventing secret-bytes leakage through `logger.info(f"{sk}")`,
  `ApplicationError(str(sk))` in workers, or pytest failure repr
  dumps. Different keys remain distinguishable via the public-key
  prefix.
- **Other Temporal correctness fixes.** `trusted_roots_provider`
  refresh now routes through `_build_authorizer` so
  `clearance_requirements` and the current SRL survive key rotation.
  `TenuoWorkerInterceptor(cfg)` with only `trusted_roots_provider=`
  no longer raises `ConfigurationError` when it installs the default
  control plane (shallow-copies the config instead of
  `dataclasses.replace`, which would re-run `__post_init__`).
  Signal/update denial events log the real warrant id (decoded from
  the stored header) with `<no-warrant>` / `<undecodable-warrant>`
  sentinels for edge cases. `TenuoMetrics._latencies` is a bounded
  ring (1024 samples). A malformed `x-tenuo-pop` header surfaces as
  non-retryable `PopVerificationError` instead of a raw
  `binascii.Error`. `authorized_signals=[]` /
  `authorized_updates=[]` (a deny-everything footgun) is rejected at
  config time; use `None` to disable the allowlist.
  `emit_for_enforcement` honors `redact_args_in_logs=True` on both
  paths so arg values aren't leaked off-host.
  `TenuoTemporalPlugin` now works on a copy of the user's config so
  two workers sharing one config stay isolated.
- **Temporal sandbox / config hardening.** Tenuo's domain exceptions
  are registered as `workflow_failure_exception_types` on supporting
  SDKs. `preload_all()` failures log at `ERROR`; `EnvKeyResolver`
  raises `ConfigurationError` instead of relying on an `os.environ`
  fallback (which is blocked inside the sandbox);
  `ensure_tenuo_workflow_runner` warns for `UnsandboxedWorkflowRunner`
  and unknown custom runners; the duplicate-registration error points
  at `Client.connect(plugins=[plugin])`.
- **Temporal polish and docs.** Removed placeholder config fields
  (`signal_constraints`, `update_constraints`, `enable_tracing`) and
  dead helpers (`_compute_pop_challenge`, `POP_WINDOW_SECONDS`,
  `_MintRequest.holder_bytes` / `clearance_bytes`). Demoted the
  interceptor's startup `INFO` log to `DEBUG`.
  `TENUO_TEMPORAL_SIMPLE_PLUGIN_NAME` is an alias of
  `TENUO_TEMPORAL_PLUGIN_ID`. Fixed broken doc anchors, a stale
  Python-version note, a misleading `TenuoWarrantContextPropagator`
  docstring, a `docs/enforcement.md` rename regression, and the
  `examples/temporal/README.md` `activity_fns` guidance (the plugin
  auto-discovers from `Worker(activities=...)`). Runnable
  `quickstart.md` and `approvals.md` Temporal snippets now import
  `Client` and define `resolver`. Added three operational subsections
  to `docs/temporal-reference.md`: warrant TTL vs. workflow lifetime,
  Temporal event-history overhead (with a worked 200-activity example;
  `warrant_hash` + LRU cache is flagged as planned for v0.2), and
  `KeyResolver` ↔ workflow-sandbox compatibility.
- **MCP PoP parity across config asymmetry.** A client without a
  `CompiledMcpConfig` loaded (or with a different one) can now call a
  server that has a config; PoP byte parity no longer depends on the
  extraction schema. Signature-verification denials now only mean
  what they should: the caller is not the legitimate holder of the
  warrant.
- **`None` tool-call arguments no longer crash signing / verification.**
  Both MCP client and verifier apply `strip_none_values` symmetrically
  before the FFI boundary. `enforce_tool_call_async` (used by
  `SecureMCPClient(..., warrant_context=True)`) canonicalizes the
  same way before approval-gate evaluation, PoP signing, and
  authorizer checks.
- **Removed misleading "unauthenticated arguments" server warning.**
  Under split-view authorize, every raw wire arg is covered by the
  PoP signature regardless of the extraction mapping.

### Migration

- Upgrade client and server together. A pre-upgrade client talking to a
  post-upgrade server (or vice versa) will still cross-verify in the
  common case where client and server have identical configs loaded **and**
  no tool arguments are booleans, but will otherwise silently fail because
  the signed bytes differ under one of the two canonicalization changes
  in this release. If you cannot upgrade both sides simultaneously, pin
  the `tenuo-python` / `tenuo-core` versions on each side and plan a
  coordinated rollout.

## [0.1.0-beta.22] - 2026-04-14

### Fixed

- **Delegation constraint violations no longer hang workflows** — `TemporalConstraintViolation` raised inside `tenuo_execute_child_workflow()`, `workflow_grant()`, and `workflow_issue_execution()` is now wrapped as `ApplicationError(non_retryable=True)`. Previously, misconfigured delegation chains (e.g. delegating a tool the parent doesn't have) caused infinite Temporal retries.
- **PopDedupStore warning downgraded to DEBUG** — the "using in-memory PopDedupStore" message no longer prints at WARNING level on every worker startup during local development.

### Added

- **`client_interceptor` auto-discovery** — `execute_workflow_authorized()` and `start_workflow_authorized()` now find the `TenuoClientInterceptor` automatically from the client's plugin config. The `client_interceptor` parameter is optional when using `TenuoTemporalPlugin`.
- **Key format auto-detection** — `EnvKeyResolver` now accepts both base64 and hex-encoded keys in `TENUO_KEY_*` environment variables (auto-detected by length and character set).
- **`__dir__()` on `tenuo.temporal`** — lazy-loaded symbols now appear in `dir()`, `help()`, and tab-completion.
- **`start_workflow_authorized()` documented** — getting-started guide and reference now show the signal/query pattern alongside `execute_workflow_authorized()`.
- **`TENUO_KEY_` convention documented** — getting-started guide and reference now explain the `key_id` → env var mapping with a table and inline key generation example.
- **`UrlSafe` vs `UrlPattern` clarified** — reference doc now explains the distinction (structured validation vs glob matching) and when to use each.

### Changed

- **Examples use public imports and `TenuoTemporalPlugin`** — all 5 example files (`demo.py`, `delegation.py`, `multi_warrant.py`, `cloud_iam_layering.py`, `temporal_mcp_layering.py`) now import from `tenuo.temporal` (not private `_`-prefixed submodules) and use `TenuoTemporalPlugin` with `Client.connect(plugins=[...])` instead of manual `TenuoPlugin` + `SandboxedWorkflowRunner`.
- **`activity_fns` removed from examples** — `TenuoTemporalPlugin` auto-discovers activity functions from the worker config, so explicit `activity_fns=[...]` is no longer needed (or shown) in examples.

## [0.1.0-beta.21] - 2026-04-14

### Changed

- **Modularized `tenuo.temporal` package** — the monolithic `temporal.py` (5 300+ lines) is now 15 focused submodules (`_interceptors`, `_workflow`, `_client`, `_config`, `_pop`, `_headers`, `_decorators`, `_state`, `_dedup`, `_observability`, `_constants`, `_resolvers`, `_warrant_source`, `exceptions`, `temporal_plugin`). Public imports (`from tenuo.temporal import X`) are unchanged thanks to `__getattr__` lazy loading. Internal (`_`-prefixed) symbols must now be imported from their submodule.
- **`docs/temporal.md` split** — deep reference content moved to `docs/temporal-reference.md` (908 lines). Quick-start guide stays in `temporal.md`.
- **Removed `docs/temporal-sandbox-passthrough.md`** — rationale folded into `temporal-reference.md`.

### Fixed

- **`TenuoMetrics` now wired into interceptors** — `record_authorized` and `record_denied` are called on allow/deny paths when a `TenuoMetrics` instance is configured. Previously the `metrics` config field was accepted but never used.
- **`WarrantExpired` raised consistently** — core `ExpiredError` is now surfaced as `WarrantExpired` instead of being wrapped as a generic `TemporalConstraintViolation`.
- **Denial metrics include latency** — `start_ns` is now passed to all `_emit_denial_event` call sites (chain-depth denial was missing it).
- **Removed stale "partner program" terminology** from code comments, test names, and docs.

### Added

- **Activity summaries for Temporal Web UI** — the outbound interceptor auto-prefixes activity summaries with `[tenuo.TenuoTemporalPlugin] <tool>` for debuggability in the Temporal UI. `tenuo_execute_activity` accepts a `summary` kwarg. (#376)
- **`error_code` on all Temporal exception classes** — `TenuoContextError` (`CONTEXT_MISSING`), `TenuoArgNormalizationError` (`ARG_NORMALIZATION_FAILED`), and `TenuoPreValidationError` (`PRE_VALIDATION_FAILED`) now carry `error_code` like all other exception types.
- **`_bind_warrant_headers` helper** — deduplicates warrant resolution logic between `execute_workflow_authorized` and `start_workflow_authorized`.
- **`PopDedupStore` in `_dedup.py`** — PoP replay deduplication extracted from `exceptions.py` to its own module.
- **Package layout table** in `docs/temporal-reference.md` mapping public symbols to canonical submodule homes.
- **New tests:** UrlSafe/Wildcard constraint interceptor tests, metrics wiring tests (allow + deny), error_code presence tests, `set_activity_approvals` unit tests.

## [0.1.0-beta.20] - 2026-04-13

### Breaking

- **Removed `trusted_approvers` and `approval_threshold` from `TenuoPluginConfig`.**
  The warrant is now the single source of truth for who can approve and how many
  approvals are required. Passing these options to `TenuoPluginConfig()` will raise
  `TypeError`. Set `required_approvers` and `approval_threshold` on the warrant at
  mint time instead.

### Security

- **Temporal child workflow header isolation** — child workflows started via `workflow.execute_child_workflow()` no longer inherit parent Tenuo headers. Use `tenuo_execute_child_workflow()` for explicit attenuation. (#349)
- **Temporal mint activity fail-closed** — `_tenuo_internal_mint_activity` raises `TenuoContextError` if the parent warrant lacks `issue_execution()` instead of silently falling back to `attenuate()`. (#349)
- **CodeQL path injection fix** — resolved path injection alert in docs preview server. (#361)
- **Authorizer approval response blind spots** — fixed cases where the authorizer could miss approval verification errors. (#362)

### Added

- **A2A approval transport** — threaded approval transport through the A2A adapter for human-in-the-loop flows. (#363)
- **`tenuo_continue_as_new()` attenuation guard** — raises `NotImplementedError` if the `tenuo_attenuation` argument is provided (not yet implemented). (#349)

### Fixed

- **WASM connect token field key** — corrected the field key used for registration tokens in WASM builds. (#357)
- **Connect token URL normalization** — fixed URL normalization and removed phantom Helm ServiceMonitor. (#360)
- **Stale doc references** — removed `llms.txt`, `INTEGRATION_MAINTENANCE.md`, IETF stub, and fixed dead API references. (#358, #359)
- **Docs merge artifact** — removed `HEAD` merge artifact from `temporal.md` security heading, corrected `current_warrant()` docs, fixed code fences and missing imports. (#349)

### Changed

- **`@guard` enforcement delegation** — refactored `@guard` to delegate enforcement to `enforce_tool_call`. (#356)

## [0.1.0-beta.19] - 2026-04-10

### Security

- **Guarded telemetry emissions** — all `emit_for_enforcement` calls across every adapter are now wrapped in `try/except` with `logger.warning` so a control-plane outage cannot crash the authorization path.
- **MCP client connection detection** — replaced fragile string-matching on exception class names with proper `isinstance` checks.
- **Explorer** — Vite updated to 8.0.8+ (addresses GHSA-p9ff-h696-f583, GHSA-v2wj-q39q-566r, GHSA-4w7w-66w2-5vf9).

### Added

- **MCP `request_hash` threading** — Rust-computed approval request hash flows through `MCPVerificationResult`, the JSON-RPC error payload, and `MCPApprovalRequired` so clients can correlate approvals end-to-end.
- **`tenuo.cp_transport`** — HTTP submission extracted from `tenuo.cp_approval`; core is now pure protocol/serialization.
- **ADK `redact_args_in_logs`** — `TenuoGuard` can redact tool arguments in audit logs to prevent PII leakage.
- **Property-based test suite** — 20+ Hypothesis test modules covering enforcement, FFI boundaries, MCP, Temporal, FastAPI, LangChain/LangGraph, A2A, and agent frameworks.

### Changed

- **MCP client reconnect** — exponential backoff with jitter instead of immediate retry; `.tools` returns a snapshot for thread safety.
- **Temporal dedup cache** — `OrderedDict`-backed eviction (O(1) amortized); `resolve_sync` has a 30 s timeout.
- **LangGraph** — warrant deserialization capped at 64 KB; request IDs use full UUIDs.
- Removed stale "Tenuo Cloud" references from open-source docstrings.

## [0.1.0-beta.18] - 2026-04-09

### Added

- **FastMCP `TenuoMiddleware`** — `tenuo.mcp.TenuoMiddleware` runs `MCPVerifier` on every `tools/call` via FastMCP's middleware pipeline. Optional `tenuo[fastmcp]` extra.
- **Temporal `TenuoTemporalPlugin`** — registers client + worker interceptors and sandbox passthrough. `TenuoPluginConfig.from_env()` for zero-config setup.
- **Telemetry auto-discovery** — set `TENUO_CONNECT_TOKEN` and all adapters report events automatically.

### Removed

- Deprecated `ApprovalPolicy`, `ApprovalRule`, `require_approval`.

### Dependencies

- `tenuo[fastmcp]` requires `fastmcp>=3.2.1`.

## [0.1.0-beta.17] - 2026-04-05

### Security

- **CodeQL / supply-chain hygiene** — `docs/_preview.py` resolves markdown only under `docs/` (realpath containment). Explorer uses `replaceAll` where global replacement is intended. Blog layout loads GoatCounter over HTTPS with Subresource Integrity.

### Added

- **Signed approval envelopes in audit payloads** — `VerifiedApproval` and `ApprovalRecord` include `signed_approval_cbor_b64` (standard base64 CBOR `SignedApproval`) so control planes can verify approver signatures independently. Python: `VerifiedApproval` type and `ChainVerificationResult.verified_approvals`.

### Documentation

- **Heartbeat receipts** — clarify when to use `SignedEvent.signature` versus `signing_payload` for verification (#327).

### Dependencies

- **PyO3 0.28** — Python extension updated for PyO3 0.28; `pyo3` is pinned to `=0.28.3` in `tenuo-core` and `tenuo-python` for reproducible builds.

## [0.1.0-beta.16] - 2026-03-31

### Added

- **Approval records in authorizer receipts** — `AuthorizationEvent` now includes verified `ApprovalRecord`s when human-in-the-loop approvals contributed to an authorization decision. Only approvals that passed all cryptographic and policy checks are included.
- `**VerifiedApproval` struct** — new type propagated through `ChainVerificationResult` to avoid redundant Ed25519 re-verification in the audit path.

### Security

- **15 new cryptographic tests** — comprehensive round-trip, tamper-detection, and domain-separation tests for `SignedApproval`, `SignedEvent`, and `RegistrationProof`/`RotationProof`.
- **8 pin tests for approval verification** — lock down security properties (forged signatures, duplicate approvers, expired approvals, wrong request hashes) across refactoring.
- **CodeQL alerts resolved** — `replaceAll` for wildcard patterns in explorer (#33, #50), SRI integrity on CDN resources (#34).

### Changed

- **A2A server hot-path optimizations** — `Warrant` class lookup via `sys.modules` instead of per-request import; audit log `write`+`flush` offloaded to thread pool via `run_in_executor`; JTI extracted once and reused.
- **PoP verification allocation reduction** — `id.to_hex()` hoisted above the window loop; `challenge_bytes` and `preimage` buffers pre-allocated and reused across iterations.
- **Cycle detection optimized** — single-element chains skip `HashSet` entirely; multi-warrant chains use `WarrantId` bytes instead of `String` formatting.
- **matchit 0.8 migration** — route patterns now use native `{param}` syntax; removed the `convert_pattern_to_matchit` translation layer.

### Dependencies

- `rand` 0.9 → 0.10, `sha2` 0.10 → 0.11 (`tenuo-core`)
- `matchit` 0.7 → 0.8 (`tenuo-core`)
- `vitest` 3 → 4, `@vitest/ui` 3 → 4 (`tenuo-explorer`)
- `codecov/codecov-action` 5 → 6
- `docker/build-push-action` 6 → 7, `docker/login-action` 3 → 4, `docker/setup-buildx-action` 3 → 4, `docker/setup-qemu-action` 3 → 4

---

## [0.1.0-beta.15] - 2026-03-28

### Added

- `**ArgApprovalGate::Exempt`** — new approval gate variant (in development). See Tenuo Cloud documentation for usage details.
- `**WRAP_TOOL_CALL_SUPPORTED` flag** exported from `tenuo.langgraph` — lets callers detect at runtime whether the installed LangGraph version supports authorization hooks (`wrap_tool_call` requires LangGraph ≥ 0.3 / Python 3.10+).
- **rand 0.9 upgrade** — `SigningKey::generate` now uses `OsRng.try_fill_bytes` with `Zeroizing<[u8; 32]>` to guarantee secure memory erasure of ephemeral key bytes.

### Security

- **Ed25519 strict verification** — `PublicKey::verify` now uses `verify_strict` (rejecting non-canonical `s` scalars and small-order `R` points) and `PublicKey::from_bytes` rejects small-order / weak public keys at import time, closing the Ed25519 cofactor attack surface.
- **I1 delegation authority check** added to `Authorizer::verify_link` — child warrant's issuer must equal the parent's `authorized_holder`, preventing forged delegation chains constructed outside the SDK.
- **Approval gate monotonicity** enforced at wire-verification time in `Authorizer::verify_link` — gates cannot be weakened or stripped in hand-crafted chains that bypass `AttenuationBuilder`.
- **WASM `verify_approval_set` deduplication** corrected — approval entries are now deduplicated by approver public key rather than by list index, preventing approval replay with duplicate keys.
- `**TenuoToolNode` fail-fast on unsupported LangGraph** — constructor raises `RuntimeError` (instead of silently creating a non-enforcing node) when `wrap_tool_call` is unavailable.
- `**guard()` raises on unsupported clients** — passing an Anthropic, Vertex, or unknown client now raises `NotImplementedError` instead of returning an unguarded client.
- **Temporal `dry_run` visibility** — `TenuoInterceptorConfig(dry_run=True)` now emits a `warnings.warn` (Python-level) in addition to a logger warning, ensuring the shadow-mode flag surfaces even when logging is suppressed.

### Fixed

- **picomatch CVE** (CVSS 5.3 — prototype pollution via POSIX bracket expressions) patched in `tenuo-explorer` build toolchain via npm `overrides` pinning `picomatch ≥ 4.0.4`.

### Dependencies

- `rand` 0.8 → 0.9 (`tenuo-core`)
- `moka` 0.12.14 → 0.12.15 (`tenuo-core`)
- `tempfile` 3.26.0 → 3.27.0 (`tenuo-core`)

---

## [0.1.0-beta.14] - 2026-03-21

### Added

- **WASM constraint builder — type-keyed dispatch**: `create_warrant_from_config` now accepts `{ "type": "Shlex", ... }`, `{ "type": "UrlSafe", ... }`, `{ "type": "Subpath", ... }` and all other constraint types directly, alongside the existing key-based format.
- **WASM constraint builder — full `UrlSafe` support**: All `UrlSafe` fields are now configurable: `allow_ports`, `schemes`, `block_private`, `block_loopback`, `block_metadata`, `block_reserved`, `block_internal_tlds`.
- **WASM constraint builder — `Shlex` `allowed` alias**: Accepts both `"allow"` and `"allowed"` as the binary list key.

### Fixed

- Audit receipts now always carry the confirmed authorizer identity, not a pre-registration placeholder.
- `UrlSafe` decoded output now correctly includes `block_reserved: false` when explicitly overridden.
- Five pre-existing Clippy warnings in `tenuo-wasm` resolved.

---

## [0.1.0-beta.13] - 2026-03-20

### Added

- `**TENUO_CONNECT_TOKEN`**: Single-token onboarding for the `tenuo-authorizer` binary and Python SDK. Copy the token from the dashboard — no separate URL, API key, or signing key env vars needed.
  - Signing key is auto-generated if not provided.
  - Authorizer name defaults to pod/hostname when not set explicitly.
- `**/status` endpoint** on the authorizer binary: exposes registration state and uptime for health checks and readiness probes.

### Fixed

- **Security**: `rustls-webpki` upgraded to `0.103.10` (`RUSTSEC-2026-0049`).
- Several correctness gaps in the connect token startup path.

---

## [0.1.0-beta.12] - 2026-03-19

### Added

- **Tenuo Cloud integration** for Python SDK: authorization decisions can be streamed to Tenuo Cloud for audit and observability. Works with MCP, LangGraph, Temporal, and Google ADK.
- **WASM — `evaluate_approval_gates()`**: Check whether a tool call requires human approval before proceeding.
- **Formal verification**: Alloy models and Z3 proofs for core AAT constraint properties, with conformance oracle tests bridging the formal models to the Rust implementation.
- **IETF Draft**: Published `draft-niyikiza-oauth-attenuating-agent-tokens-00`.

### Fixed

- **Three attenuation soundness holes** (`#227`): Cross-type coercions that could allow authority expansion through delegation.
- **Temporal integration**: Replay deduplication, Python 3.9 compatibility, dry-run shadow mode.
- **Explorer npm vulnerabilities**: Upgraded `vite`, `@vitejs/plugin-react`, `jsdom`.

### Changed

- `reqwest` upgraded from `0.11` to `0.13`, `thiserror` from `1.0` to `2.0`, `tower` from `0.4` to `0.5`.

---

## [0.1.0-beta.11] - 2026-03-06

### Added

#### MCP Server-Side Verification

- `**MCPVerifier`**: Framework-agnostic server-side warrant verification for MCP tool handlers
- `**verify_mcp_call()`**: Standalone convenience function for one-off verification
- **Multi-transport client**: `SecureMCPClient` now supports SSE and StreamableHTTP transports in addition to stdio
- `**params._meta` transport**: Warrant + PoP are carried in the MCP spec's extension point (`params._meta["tenuo"]`), keeping tool arguments clean — no schema pollution
- **MCP session reconnection**: `SecureMCPClient` auto-reconnects on transport failures (`EOFError`, `EPIPE`, `ECONNRESET`, `anyio.ClosedResourceError`) with a single retry
- **JSON-RPC error codes**: `-32001` (denied), `-32002` (approval required), `-32602` (invalid params)

#### A2A Automated Handshake (CSR Pattern)

- `**agent/register` endpoint**: Agents request warrants at runtime without pre-configured key sharing
- `**WarrantRequest` / `VerifiedWarrantRequest`**: Typed dataclasses for the registration protocol
- **Self-signed challenge token**: Proves key ownership via Ed25519 without a round-trip
- `**issue()` oracle**: Handler receives a bound callable — the signing key never leaves the server
- `**RegistrationDisabledError` (-32017)** / `**RegistrationDeniedError` (-32018)**: Structured errors for the registration flow
- `**A2AClient.request_warrant()`**: Client-side method to perform the full CSR handshake
- `**A2AServerBuilder.registration_handler()`**: Server-side configuration for the handler

#### Approval Gates (renamed from Guards)

- `**approval_gate.rs`**: Renamed guard module to approval gate for clarity — per-tool approval policy evaluation
- `**ApprovalGate`**: Replaces `Guard` across core, Python bindings, and all integrations
- `**GuardTriggered` exception**: Exposed in Python SDK for approval gate evaluation results

#### Core Hardening

- **Clearance monotonicity fix**: Clearance levels now correctly enforce monotonic narrowing during delegation
- **Extension validation**: Fixed gaps in warrant extension validation
- **PoP error clarity**: `PopExpired` message now says "outside replay window" instead of ambiguous wording

#### A2A Protocol

- **Structured error types**: `TenuoA2AError`, `HandshakeError`, `VerificationError` for better error handling
- **Typed protocol messages**: `TaskRequest`, `TaskResponse`, `StreamEvent` dataclasses
- **Improved client**: Retry logic, connection pooling, and better error propagation

### Fixed

- Flaky timing-sensitive tests in CI (autogen expiry, MCP guard denial mode)
- mypy compatibility for optional `mcp` stubs on Python 3.9
- Deprecated API references in docs (`.attenuate()`, `Warrant.issue()`)
- Prevent logging of sensitive key material in A2A server
- Temporal key preloading and workflow sandbox restrictions
- Explorer clipboard error handling and tool arg auto-populate

### Documentation

- Updated `docs/mcp.md` with server-side verification and multi-transport examples
- Removed deprecated API patterns from cross-language comparison table

---

## [0.1.0-beta.10] - 2026-02-20

### Added

#### Human-in-the-Loop Approvals

- **ApprovalPolicy**: Cryptographically verified human authorization for sensitive tool calls
- **M-of-N multi-sig**: `threshold` parameter on `ApprovalPolicy` — require multiple approvers (e.g., 2-of-3) before execution
- **Configurable TTL hierarchy**: Policy `default_ttl` → handler `ttl_seconds` → 300s fallback
- **Diagnostic error messages**: Specific rejection reasons for 1-of-1 failures; summary for m-of-n (e.g., "required 2, received 1 [rejected: 1 expired, 1 not trusted]")
- **Built-in handlers**: `cli_prompt()`, `auto_approve()`, `auto_deny()`, `sign_approval()` — all produce real Ed25519 `SignedApproval` tokens
- **Framework integration**: `.approval_policy()` and `.on_approval()` on all GuardBuilders (CrewAI, AutoGen, OpenAI, Google ADK, LangGraph, LangChain)
- **13 Rust security tests** for m-of-n verification, **11 Python m-of-n tests**, **9 TTL propagation tests**

#### Temporal Integration Improvements

- **Transparent PoP**: Outbound workflow interceptor computes Proof-of-Possession automatically for `workflow.execute_activity()` — no wrapper needed
- `**activity_fns` config**: `TenuoInterceptorConfig` accepts activity functions for parameter name resolution
- **Authorizer API hardening**: `check_chain()` and `authorize_one()` — two independent security boundaries
- **Mandatory PoP timestamp**: `warrant.sign()` requires explicit `timestamp` argument for replay safety

#### Developer Experience

- **Wire fidelity tests**: Verify all constraint types survive serialization roundtrip
- **Example rot detection**: `test_examples.py` validates all examples import and parse correctly
- **Examples README**: Comprehensive listing of all 80+ examples across all integrations

### Fixed

- Temporal interceptor: add missing `init()` and `workflow_interceptor_class()` methods
- `tenuo_headers()`: use `secret_key_bytes()` for `SigningKey`
- Deprecated `.attenuate()` calls in Google ADK docs, `Warrant.issue()` in docs and notebook
- Runtime errors in 7 examples: context_pattern, hierarchical_delegation, fastapi_integration, approval_policy_demo, jit_warrant_demo, async_patterns, langgraph_mcp_integration
- Python 3.9 dropped from macOS/ARM CI runners (EOL, prebuilt packages broken on newer macOS)

### Documentation

- `**docs/approvals.md`**: Complete approval policy guide with m-of-n, TTL hierarchy, framework integration, and security properties

## [0.1.0-beta.9] - 2026-02-17

### Added

- **Temporal distributed deployment**: Header propagation via outbound interceptor — works when client and worker are separate processes
- `**AuthorizedWorkflow`**: Base class with fail-fast validation and automatic PoP
- `**TenuoClientInterceptor`**: Client-side warrant header injection
- **Live integration tests**: 36 tests including 5 against an in-process Temporal server
- **Examples**: `demo.py`, `multi_warrant.py`, `delegation.py`

### Fixed

- Broken header propagation in distributed Temporal deployments
- AWS/GCP key resolver tests on CI without cloud SDKs installed
- mypy errors for optional dependencies (`temporalio`, `google.adk`, `agents`)

## [0.1.0-beta.8] - 2026-02-14

### Added

#### Unified Enforcement Module

- **Shared `enforce_tool_call()` function**: Single code path for all Python integrations (LangGraph, CrewAI, AutoGen, OpenAI, Google ADK)
- `**_enforcement.py`**: 670+ lines of shared enforcement logic with consistent behavior across frameworks
- `**BaseGuardBuilder`**: DRY builder pattern extracted to `_builder.py` for all integration guard builders
- **Defense-in-depth documentation**: Clear separation between Python-side policies (UX) and Rust core (security boundary)
- **Tool risk schemas**: `ToolSchema` with risk levels (`critical`, `high`, `medium`, `low`) and recommended constraints

#### Temporal Integration (`tenuo[temporal]`)

- **Workflow authorization**: Warrant-based protection for Temporal workflows
- **Activity guards**: Constraint enforcement on Temporal activities

#### Authorizer Improvements

- **Signing key requirement**: Authorizers now require signing keys for cryptographic receipts (breaking change)
- **Audit events for denials**: Missing/invalid warrant denials now emit audit events
- **CBOR encoding fix**: Warrant chains encoded as byte strings (not arrays) per spec

#### CrewAI Integration (`tenuo[crewai]`)

- **GuardBuilder API**: Fluent builder for protecting CrewAI tools with Tenuo authorization
- **Tier 1 (constraints-only)**: Lightweight validation using `GuardBuilder().allow("tool", arg=Constraint).build()`
- **Tier 2 (warrants + PoP)**: Cryptographic enforcement with `WarrantDelegator` for hierarchical delegation
- **GuardedCrew**: Policy-based multi-agent crew protection with seal mode to prevent delegation circumvention
- **Tool Namespacing**: `agent_role::tool_name` prevents cross-agent confusion in multi-agent scenarios
- **Hierarchical Delegation**: Manager → Worker patterns with attenuation-only narrowing
- `**on_denial` modes**: `raise` (default), `log`, or `skip` for flexible error handling
- **4 complete examples**: Basic protection, hierarchical delegation, guarded crew, and flow integration
- **3,074 lines of tests**: Comprehensive unit, adversarial, and integration test coverage

#### Version Compatibility System

- **Runtime Version Warnings**: Non-blocking warnings for known version issues instead of hard failures
- **Compatibility Matrix Documentation**: Tracks minimum/recommended/latest versions for all integrations (OpenAI, AutoGen, CrewAI, LangChain, LangGraph, MCP, Google ADK)
- **Automated Monitoring**: Dependabot + CI compatibility matrix + upstream release monitor for early breaking change detection
- **Integration Maintenance Guide**: `INTEGRATION_MAINTENANCE.md` contributor runbook for managing integration lifecycle
- **Smoke Tests**: API contract verification across minimum and latest dependency versions

#### Security & Reliability Improvements

- **A2A Security Fixes**: 4 critical security issues resolved in A2A server
  - Fail-closed audience validation (missing/mismatched `aud` claims now rejected)
  - Robust expiry checking with proper None handling
  - Constraint deserialization support for Range, Cidr, OneOf, NotOneOf, Regex
  - Config validation with fail-closed behavior for secure defaults
- **Integration Consistency**: Standardized holder verification approach across CrewAI, A2A, and Google ADK (all now trust Rust core's cryptographic PoP verification)
- **Google ADK Warnings**: Added security warnings and runtime detection for argument remapping validation bypass risks

### Changed

- **Version Constraints**: Relaxed to permissive constraints with runtime warnings (e.g., `crewai>=1.0` instead of pinned versions)
- **Holder Verification**: Removed redundant Python-side holder checks in CrewAI (Rust core's `verify_pop()` provides cryptographic enforcement)
- **Maturin 1.12 compatibility**: Updated build configuration for latest maturin

### Dependencies

- Upgraded `axum` from 0.7.9 to 0.8.8
- Upgraded `cel-interpreter` from 0.8.1 to 0.10.0
- Upgraded `moka` from 0.12.12 to 0.12.13
- Upgraded `secrecy` to 0.10.x and `pyo3` to 0.24.1
- Explorer: React 18 → 19, jsdom 23 → 28, Playwright 1.58

### Documentation

- Added "Shared Enforcement Core" section to `enforcement.md`
- Added "Tool Policies (Defense in Depth)" section explaining risk levels and schemas
- Added FastAPI/A2A troubleshooting to `debugging.md`
- Added comprehensive CrewAI integration guide (`docs/crewai.md`, 779 lines)
- Added compatibility matrix with version recommendations (`docs/compatibility-matrix.md`, 193 lines)
- Added integration maintenance system documentation (`INTEGRATION_MAINTENANCE.md`, 143 lines)
- Updated main README to feature CrewAI integration
- Created security review documentation for all three integrations

---

## [0.1.0-beta.7] - 2026-02-01

### Added

#### AutoGen Integration (`tenuo[autogen]`)

- **GuardBuilder API**: Fluent builder for protecting AutoGen AgentChat tools with Tenuo authorization
- **Tier 1 (constraints-only)**: Lightweight validation using `GuardBuilder().allow("tool", arg=Constraint).build()`
- **Tier 2 (warrant + PoP)**: Cryptographic enforcement with `with_warrant(warrant, signing_key)`
- **Streaming TOCTOU protection**: Buffer-verify-emit strategy via `guard_stream()` prevents time-of-check time-of-use attacks
- **Flexible argument extraction**: Handles dicts, Pydantic models, dataclasses, and positional/keyword args
- `**on_denial` modes**: `raise` (default), `log`, or `skip` for flexible error handling
- **5 demo files**: Unprotected baseline, protected tools, attenuation, GuardBuilder Tier 1/2

#### Authorizer Observability

- **Audit Event Streaming**: Authorization decisions streamed to control plane with full warrant chain (base64-encoded CBOR `WarrantStack` for chain reconstruction)
- **Runtime Metrics**: Uptime, request counts, avg/p99 latency, memory usage sent with each heartbeat
- **Environment Labels**: Auto-detected K8s context (namespace, pod, node), cloud region, and deployment identifiers
- **Aggregate Stats**: Per-heartbeat summaries (allow/deny counts, top deny reasons, top actions, unique principals/warrants)
- **SRL Health**: Tracks revocation list fetch status, verification failures, and current SRL version

### Core & Protocol

- **Approval Envelope**: Refactored `Approval` to use the `SignedApproval` envelope pattern (separating `ApprovalPayload` from signature), aligning with the v1.0 spec and matching the Warrant architecture.
- **Protocol Parity**: Synchronized `tenuo-core` with v1.0 spec, updating `WarrantType` serialization to integers (CBOR) and reconciling all test vectors.
- **Test Vectors**: Updated `docs/spec/test-vectors.md` and fixed vectors A.12/A.13 to match the canonical generator output.

### Infrastructure

- **Unified `uv` Toolchain**: Migrated all Python dependency management to `uv` for consistent, fast, and reliable builds.
- **CI Stability**: Fixed "No virtual environment" errors in GitHub Actions by using `--system` flag with `uv pip install`.

### Documentation

- **AutoGen Integration**: Added `docs/autogen.md` guide and 5 example demos
- **AgentQL Integration**: Added AgentQL integration examples.
- **Example consistency**: Standardized all `pip install` instructions in examples and notebooks to use `uv pip install`.

---

## [0.1.0-beta.6] - 2026-01-15

### Added

#### A2A Integration (`tenuo[a2a]`)

- **A2AServer**: ASGI server for receiving warrant-authorized tasks from other agents
- **A2AClient**: Client for delegating tasks to remote agents with warrant-based authorization
- **Streaming support**: Server-Sent Events (SSE) for real-time task updates with `send_task_streaming()`
- **Stream timeout**: Configurable timeout (default 5 min) prevents slow-drip DoS attacks
- **Replay protection**: In-memory cache with amortized cleanup (every 1000 requests)
- **Chain validation**: Verifies delegation chains with monotonic constraint narrowing
- **Skill constraints**: `@server.skill("name", constraints={"arg": Subpath})` binds warrant constraints to function parameters
- **Agent discovery**: `/.well-known/agent.json` endpoint with `x-tenuo` extension
- **Key pinning**: `A2AClient(url, pin_key="z6Mk...")` prevents TOFU attacks
- **Comprehensive error types**: `MissingWarrantError`, `UntrustedIssuerError`, `SkillNotGrantedError`, etc.

#### Google ADK Integration (`tenuo.google_adk`)

- **TenuoGuard**: Core class for tool authorization in ADK agents
- **TenuoPlugin**: Plugin-based integration for `InMemoryRunner`
- **GuardBuilder**: Fluent API for constraint definition (`.allow()`, `.with_warrant()`, `.map_skill()`)
- **Two-tier protection**: Tier 1 (inline constraints) and Tier 2 (warrant + PoP)
- **Tool filtering**: `guard.filter_tools()` removes unauthorized tools before agent creation
- **ScopedWarrant**: Prevents cross-agent warrant leaks in multi-agent sessions
- **Decorators**: `@guard_tool(path=Subpath("/data"))` for static constraint definition
- **Denial handling**: Configurable `on_denial` ("raise", "return", "skip")
- **Audit callbacks**: Track all authorization decisions

#### Core Improvements

- **Unified `satisfies()` method**: All constraints now expose `constraint.satisfies(value)` in Python bindings
- **Explicit `Range` coercion**: String-encoded numbers are coerced to float for Range constraints
- **Better type annotations**: Fixed mypy errors across google_adk, a2a, fastapi modules

### Security

- **Adversarial test suite**: 15+ tests for A2A security (chain splicing, issuer impersonation, PoP bypass, replay attacks, DoS)
- **Fail-closed constraint checking**: Unknown constraint types are rejected, not ignored
- **Wire-level authorization**: A2A server uses `warrant.authorize()` (Rust core) for all skill execution

### Changed

- **warrant_key default**: Google ADK now uses `"__tenuo_warrant__"` (was `"tenuo_warrant"`)
- **Removed dead code**: `denial_template` and `expiry_policy` parameters removed from TenuoGuard

### Documentation

- Updated `docs/a2a.md` with stream timeout documentation
- Updated `docs/google-adk.md` with Tier 1/Tier 2 examples
- Removed outdated internal specs (`google-adk-integration-spec-v4.md`, `tenuo-a2a.md`)
- Renamed `tenuo-llm.txt` → `llms.txt` (follows llmstxt.org convention)

---

## [0.1.0-beta.5] - 2026-01-10

### Added

#### OpenAI Integration

- **Direct API wrapping**: `guard()` function wraps `openai.OpenAI()` client with guardrails
- **GuardBuilder fluent API**: `.allow()`, `.deny()`, `.constrain()` for clean constraint definition
- **Two-tier protection**: Tier 1 (runtime guardrails) and Tier 2 (warrant + PoP)
- **Streaming TOCTOU protection**: Buffer-verify-emit pattern prevents timing attacks
- **Responses API support**: `client.responses.create()` with guardrails
- **OpenAI Agents SDK integration**: `create_tier1_guardrail()`, `create_tier2_guardrail()`
- **Tool schema validation**: Warns on typos in constraint parameter names

#### New Constraints

- **Subpath constraint**: Secure path containment that blocks `..` traversal attacks (normalizes paths lexically, blocks null bytes, requires absolute paths)
- **UrlSafe constraint**: SSRF protection that blocks dangerous URLs by default (private IPs, loopback, cloud metadata, IP encoding bypasses)
- **Shlex constraint**: Shell injection protection that validates command strings (blocks operators, substitution, expansion; requires binary allowlist)
- **Audit logging**: `AuditEvent` with session_id, constraint_hash, warrant_id
- **Debug mode**: `enable_debug()` for verbose logging
- **Pre-flight validation**: `client.validate()` catches misconfigurations early

### Security

- **Fail-closed on malformed JSON**: Agents SDK guardrail now raises `MalformedToolCall` instead of silently defaulting to `{}`
- **Skip/log mode filtering**: Responses API now filters denied function_calls from output (matching Chat Completions behavior)

---

## [0.1.0-beta.4] - 2026-01-05

### Added

#### Cryptographic Benchmark Suite

- **37 security tests** validating forgery resistance, delegation monotonicity, key separation, multi-sig enforcement, and temporal constraints
- Comprehensive report generation with `python -m benchmarks.cryptographic.report`

#### AgentDojo Integration

- Full prompt injection benchmark with Tenuo constraint enforcement
- **CEL constraints** for list validation (`value.all(r, r.endsWith('@company.com'))`)
- **JIT warrant mode** (`--jit`) for task-specific constraint policies
- Task-aware policy selection via `task_policies.py`

#### Enhanced Diagnostics

- `check_constraints_detailed()` returns structured `(field, reason)` tuples
- Robust field extraction in `why_denied()` (no more regex parsing)

### Security

- **Issuer trust verification**: `Authorizer` now verifies warrant issuer is in `trusted_roots` before any other checks
- **Path injection hardening**: FastAPI example uses `os.path.normpath` with traversal check
- **Workflow permissions**: Explicit `permissions:` blocks in GitHub Actions workflows
- **Log redaction**: Key material redacted from demo binary logs

### Improved

- CEL feature now enabled by default in Python SDK
- Better exception handling with `FeatureNotEnabled` error type
- Featured in [Awesome Object Capabilities](https://github.com/dckc/awesome-ocap)

---

## [0.1.0-beta.3] - 2026-01-03

### Added

#### Approval Security Hardening

- **Domain separation**: Approval signatures now include `tenuo-approval-v1` context prefix, preventing cross-protocol signature reuse attacks
- **Nonce for replay protection**: Each approval includes a 128-bit random nonce for cryptographic uniqueness
- **Stateless by design**: Nonces are not tracked server-side (intentional); applications can opt into tracking if needed

#### Documentation

- New "Stateless Design & Replay Protection" section in approval module docs
- Documented 6 layers of replay protection

---

## [0.1.0-beta.2] - 2026-01-01

### Added

#### Zero-Trust Constraints (Trust Cliff)

- When **any** constraint is defined on a capability, unknown fields are now **rejected by default**
- Use `Wildcard()` or `Any()` to explicitly allow specific fields
- Use `_allow_unknown=True` to opt out entirely
- `_allow_unknown` is NOT inherited during attenuation (security by design)

#### Multi-Signature Approval

- New `Approval` class for cryptographic multi-sig workflows
- `Authorizer.authorize()` now accepts a list of approvals
- `compute_approval_hash()` for creating approval request hashes
- Full CBOR/JSON serialization support for approvals

#### Enhanced Authorization Diagnostics

- `check_constraints()` for constraint validation without PoP
- Enhanced `why_denied()` with zero-trust hints and suggestions
- Exported advanced constraint types: `AnyOf`, `All`, `Not`, `Cidr`, `UrlPattern`, `Regex`, `CEL`

#### New Demos

- **JIT Warrant Demo**: Just-in-time capability proposal with human approval, orchestrator-worker delegation
- **Local LLM Demo**: Prompt injection defense with local LLMs
- **Trust Cliff Demo**: Interactive demonstration of zero-trust behavior

---

## [0.1.0-beta.1] - 2025-12-27

### Initial Release

Capability tokens for AI agents. Issue scoped, time-limited warrants that delegate authority through a chain of custody with cryptographic enforcement.

#### Core

- **Warrant API**: Issue, attenuate, authorize, delegate
- **Proof-of-Possession (PoP)**: Cryptographic holder binding
- **Monotonic Attenuation**: Authority can only shrink through delegation
- **~27μs Verification**: Offline, no network calls required
- **Constraint Types**: Pattern, Exact, Range, OneOf, Regex, CIDR, UrlPattern, Contains, Subset, All, Any, CEL

#### Python SDK

- **BoundWarrant**: Convenient key binding for repeated operations
- **Key Management**: `SigningKey.from_env()`, `SigningKey.from_file()`, `Keyring`, `KeyRegistry`
- **Debugging**: `why_denied()`, `diagnose()`, `ttl`, `capabilities`

#### Framework Integrations

- **LangChain**: `guard()` for tool authorization
- **LangGraph**: `TenuoToolNode` drop-in replacement, `load_tenuo_keys()`
- **FastAPI**: `TenuoGuard` dependency injection, `SecurityContext`
- **MCP**: `SecureMCPClient` for tool discovery

#### Developer Experience

- Interactive Explorer at [tenuo.ai/explorer](https://tenuo.ai/explorer/)
- Comprehensive documentation at [tenuo.ai](https://tenuo.ai)
- Jupyter notebooks for quick start

---

*This is the first public release.*
